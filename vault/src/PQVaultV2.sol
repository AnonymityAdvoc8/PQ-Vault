// SPDX-License-Identifier: MIT
// PQVaultV2: multi-asset (ETH, ERC-20, ERC-721, ERC-1155) escrow vault whose release path
// depends only on Keccak and ML-DSA (FIPS 204). NOT AUDITED.
pragma solidity ^0.8.25;

import {IMLDSA} from "./interfaces/IMLDSA.sol";
import {IERC20Minimal, IERC721Minimal, IERC1155Minimal} from "./interfaces/ITokens.sol";

contract PQVaultV2 {
    struct Record {
        uint64 j;           // coin index
        uint32 pos;         // attestor position
        bytes32 pkHash;     // EXTCODEHASH of the SSTORE2 pointer holding the expanded ML-DSA key
        uint64 w;           // attestor weight
        bytes sig;          // ML-DSA-44 signature on M
        uint64 L;           // interval start
        bytes32[] sigPath;  // path to R_sig   (bound in the C_cert leaf)
        bytes32[] attPath;  // path to R_att   (bound in the C_cert leaf)
        bytes32[] certPath; // path to C_cert  (not part of the leaf)
    }

    /// Checkpoint header (static tuple: ABI-encoded in place, same calldata as the flat argument list).
    struct Header {
        uint256 e; bytes32 hBlock; bytes32 stateRoot; bytes32 omega; bytes32 rAttNext; bytes32 bindRoot; uint64 Wnext; uint64 Nnext;
    }

    struct Proposal {
        bytes32 M; bytes32 omega; bytes32 rAttNext; bytes32 rAtt; bytes32 rSig; bytes32 cCert;
        uint64 e; uint64 Ws; uint64 k; uint64 proposedAt;
        uint64 openDeadline; uint64 postedAt; uint32 nPosted; uint32 open; uint8 cDepth; uint8 status; bool allPending; bool allUsed;
        address relayer; uint64 W; uint8 depth;           // W, Wp, N, depth, rAtt: snapshot of the attestor set at propose time
        address allChallenger; uint64 Wp;
        uint64 N; uint64 Wnext; uint64 Nnext;
    } // status: 1 pending, 2 finalized, 3 rejected, 4 stale (bond refunded)

    struct Challenge { address challenger; uint64 deadline; uint8 state; } // 1 open, 2 answered, 3 paid on reject, 4 bond refunded

    uint8 public constant ASSET_ETH = 0;
    uint8 public constant ASSET_ERC20 = 1;
    uint8 public constant ASSET_ERC721 = 2;
    uint8 public constant ASSET_ERC1155 = 3;

    IMLDSA public immutable mldsa;
    uint256 public constant TARGET_FP = uint256(260) << 64; // lambda + 2 log2 q + kappa_Q (128 + 128 + 4), 64.64 fixed point
    uint64 public constant KMAX = 4096;
    uint256 public constant BOND_R = 1 ether; uint256 public constant BOND_C = 0.1 ether;
    uint64 public constant T_CH = 7 days; uint64 public constant D_RESP = 1 days;
    uint64 public constant D_OPEN = 1 days; uint64 public constant D_POST = 2 days;
    uint256 public constant WDEPTH = 20; uint256 public constant SIGLEN = 2420;

    // current attestor set (updated at finalize)
    uint64 public W; uint64 public Wp; uint64 public N; uint8 public depth;
    bytes32 public rAtt;
    bytes32 public lastM;          // M of the latest finalized checkpoint (0 at deployment)
    uint256 public lastFinal;
    uint256 public nProps;
    mapping(uint256 => Proposal) internal props;
    mapping(uint256 => mapping(uint64 => Challenge)) public chals;
    mapping(uint256 => mapping(uint256 => uint256)) internal posted; // id => word => bitmap of posted coin indices
    mapping(bytes32 => bool) public spent;
    mapping(address => uint256) public owed;                          // pull payments (bonds and rewards)
    uint256 public bonded;                                            // bond ETH held; ETH withdrawals may not touch it

    uint256 private _locked = 1;
    bool private _inDeposit;

    event Deposit(bytes32 indexed beta, uint256 amount);
    event DepositERC20(bytes32 indexed beta, address indexed token, uint256 amount);
    event DepositERC721(bytes32 indexed beta, address indexed token, uint256 indexed tokenId);
    event DepositERC1155(bytes32 indexed beta, address indexed token, uint256 indexed tokenId, uint256 amount);
    event Proposed(uint256 indexed id, uint256 indexed e, bytes32 M);
    event Challenged(uint256 indexed id, uint64 indexed j, address challenger, uint64 deadline);
    event Answered(uint256 indexed id, uint64 indexed j, bool valid);
    event OpenAllRequested(uint256 indexed id, address requester, uint64 deadline);
    event RecordsPosted(uint256 indexed id, uint32 nPosted, bool complete);
    event Rejected(uint256 indexed id, address to);
    event Finalized(uint256 indexed id, uint64 indexed e, bytes32 M, bytes32 omega, bytes32 rAttNext, uint64 W, uint64 N);
    event Stale(uint256 indexed id);
    event ChallengeRefunded(uint256 indexed id, uint64 indexed j, address challenger);
    event Withdrawn(bytes32 indexed leaf, uint256 indexed id, address to, uint256 amount);
    event WithdrawnAsset(
        bytes32 indexed leaf,
        uint256 indexed id,
        uint8 indexed assetType,
        address token,
        uint256 tokenId,
        address to,
        uint256 amount
    );
    event Claimed(address indexed to, uint256 amount);

    modifier nonReentrant() {
        require(_locked == 1, "reentrant");
        _locked = 2;
        _;
        _locked = 1;
    }

    constructor(IMLDSA _mldsa, bytes32 _rAtt, uint64 _W, uint64 _N) {
        require(_W >= 3 && _N >= 1 && _N <= (uint64(1) << 32), "set");
        mldsa = _mldsa; rAtt = _rAtt;
        _setSet(_W, _N);
    }

    function status(uint256 id) external view returns (uint8) { return props[id].status; }
    function epochOf(uint256 id) external view returns (uint64) { return props[id].e; }
    function msgOf(uint256 id) external view returns (bytes32) { return props[id].M; }
    function openCount(uint256 id) external view returns (uint32 open, uint32 nPosted, bool allPending) {
        Proposal storage c = props[id]; return (c.open, c.nPosted, c.allPending);
    }

    function challengeDeadline(uint256 id) public view returns (uint256 d) {
        Proposal storage c = props[id];
        d = uint256(c.proposedAt) + T_CH;
        if (c.postedAt != 0 && uint256(c.postedAt) + D_POST > d) d = uint256(c.postedAt) + D_POST;
    }

    /// The message signed by the attestors: binds chain, vault, epoch, the previous checkpoint and every header field.
    function checkpointMsg(Header calldata h, bytes32 prevM) public view returns (bytes32) {
        return keccak256(abi.encode("PQV-CP", block.chainid, address(this), h.e, prevM, h.hBlock, h.stateRoot,
            h.omega, h.rAttNext, h.bindRoot, h.Wnext, h.Nnext));
    }

    /// Compute the multi-asset withdrawal leaf committed under a finalized checkpoint's omega root.
    function assetLeaf(
        uint8 assetType,
        address token,
        uint256 tokenId,
        address recipient,
        uint256 amount,
        uint64 nonce
    ) public view returns (bytes32) {
        return keccak256(abi.encodePacked(
            bytes1(0x02), address(this), block.chainid, assetType, token, tokenId, recipient, amount, nonce
        ));
    }

    // ---------------- custody: deposits ----------------
    function deposit(bytes32 beta) external payable {
        require(msg.value > 0, "zero");
        emit Deposit(beta, msg.value);
    }

    /// Deposit ERC-20 tokens; records the exact received delta to support fee-on-transfer tokens.
    function depositERC20(bytes32 beta, address token, uint256 amount) external nonReentrant {
        require(token != address(0) && amount > 0, "params");
        uint256 beforeBal = IERC20Minimal(token).balanceOf(address(this));
        _safeTransferFrom(token, msg.sender, address(this), amount);
        uint256 received = IERC20Minimal(token).balanceOf(address(this)) - beforeBal;
        require(received > 0, "zero");
        emit DepositERC20(beta, token, received);
    }

    /// Deposit an ERC-721 NFT into the vault.
    function depositERC721(bytes32 beta, address token, uint256 tokenId) external nonReentrant {
        require(token != address(0), "token");
        _inDeposit = true;
        IERC721Minimal(token).safeTransferFrom(msg.sender, address(this), tokenId);
        _inDeposit = false;
        emit DepositERC721(beta, token, tokenId);
    }

    /// Deposit ERC-1155 tokens into the vault; records the received delta, as depositERC20 does.
    function depositERC1155(bytes32 beta, address token, uint256 tokenId, uint256 amount) external nonReentrant {
        require(token != address(0) && amount > 0, "params");
        uint256 beforeBal = IERC1155Minimal(token).balanceOf(address(this), tokenId);
        _inDeposit = true;
        IERC1155Minimal(token).safeTransferFrom(msg.sender, address(this), tokenId, amount, "");
        _inDeposit = false;
        uint256 received = IERC1155Minimal(token).balanceOf(address(this), tokenId) - beforeBal;
        require(received > 0, "zero");
        emit DepositERC1155(beta, token, tokenId, received);
    }

    // The receiver hooks are callable by anyone, and a deposit function accepts any token contract, so a
    // Deposit* event proves nothing by itself: `token` may be the caller's own contract. Whoever builds omega
    // must credit only allow-listed tokens and check the vault's balance or ownership at the event's block.

    /// Accept direct ERC-721 safeTransferFrom when data carries a 32-byte beta, or during depositERC721.
    function onERC721Received(address, address, uint256 tokenId, bytes calldata data) external returns (bytes4) {
        if (!_inDeposit) {
            require(data.length == 32, "beta");
            bytes32 beta = abi.decode(data, (bytes32));
            emit DepositERC721(beta, msg.sender, tokenId);
        }
        return this.onERC721Received.selector;
    }

    /// Accept direct ERC-1155 safeTransferFrom when data carries a 32-byte beta, or during depositERC1155.
    function onERC1155Received(address, address, uint256 id, uint256 value, bytes calldata data) external returns (bytes4) {
        if (!_inDeposit) {
            require(data.length == 32 && value > 0, "beta");
            bytes32 beta = abi.decode(data, (bytes32));
            emit DepositERC1155(beta, msg.sender, id, value);
        }
        return this.onERC1155Received.selector;
    }

    function onERC1155BatchReceived(
        address,
        address,
        uint256[] calldata ids,
        uint256[] calldata values,
        bytes calldata data
    ) external returns (bytes4) {
        require(data.length == 32 && ids.length == values.length && ids.length > 0, "beta");
        bytes32 beta = abi.decode(data, (bytes32));
        for (uint256 i = 0; i < ids.length; i++) {
            require(values[i] > 0, "zero");
            emit DepositERC1155(beta, msg.sender, ids[i], values[i]);
        }
        return this.onERC1155BatchReceived.selector;
    }

    function supportsInterface(bytes4 interfaceId) external pure returns (bool) {
        return interfaceId == 0x01ffc9a7 // ERC165
            || interfaceId == 0x150b7a02 // ERC721Receiver
            || interfaceId == 0x4e2312e0; // ERC1155Receiver
    }

    // ---------------- custody: withdrawals ----------------
    /// Backwards-compatible v1 native ETH withdrawal (leaf prefix 0x00). This leaf and the ASSET_ETH leaf of
    /// withdrawAsset have separate nullifiers: an omega must commit each ETH payout in one format only.
    function withdraw(uint256 id, address payable recipient, uint256 amount, uint64 nonce, uint256 index, bytes32[] calldata path)
        external
        nonReentrant
    {
        require(props[id].status == 2, "not final");
        require(recipient != address(0) && amount > 0, "params");
        require(path.length == WDEPTH && index < (uint256(1) << WDEPTH), "depth");
        bytes32 leaf = keccak256(abi.encodePacked(bytes1(0x00), address(this), block.chainid, recipient, amount, nonce));
        require(!spent[leaf], "spent");
        require(_climb(leaf, index, path) == props[id].omega, "bad proof");
        spent[leaf] = true; // effects before interaction
        emit Withdrawn(leaf, id, recipient, amount);
        require(address(this).balance >= bonded + amount, "bonds");
        (bool ok,) = recipient.call{value: amount}("");
        require(ok, "transfer");
    }

    /// Multi-asset withdrawal for ETH, ERC-20, ERC-721, or ERC-1155 (leaf prefix 0x02).
    function withdrawAsset(
        uint256 id,
        uint8 assetType,
        address token,
        uint256 tokenId,
        address payable recipient,
        uint256 amount,
        uint64 nonce,
        uint256 index,
        bytes32[] calldata path
    ) external nonReentrant {
        require(props[id].status == 2, "not final");
        require(recipient != address(0), "recipient");
        require(path.length == WDEPTH && index < (uint256(1) << WDEPTH), "depth");
        bytes32 leaf = assetLeaf(assetType, token, tokenId, recipient, amount, nonce);
        require(!spent[leaf], "spent");
        require(_climb(leaf, index, path) == props[id].omega, "bad proof");
        spent[leaf] = true; // effects before interaction
        emit WithdrawnAsset(leaf, id, assetType, token, tokenId, recipient, amount);

        if (assetType == ASSET_ETH) {
            require(token == address(0) && tokenId == 0 && amount > 0, "eth params");
            require(address(this).balance >= bonded + amount, "bonds");
            (bool ok,) = recipient.call{value: amount}("");
            require(ok, "transfer");
        } else if (assetType == ASSET_ERC20) {
            require(token != address(0) && tokenId == 0 && amount > 0, "erc20 params");
            _safeTransfer(token, recipient, amount);
        } else if (assetType == ASSET_ERC721) {
            require(token != address(0) && amount == 1, "erc721 params");
            IERC721Minimal(token).safeTransferFrom(address(this), recipient, tokenId);
        } else if (assetType == ASSET_ERC1155) {
            require(token != address(0) && amount > 0, "erc1155 params");
            IERC1155Minimal(token).safeTransferFrom(address(this), recipient, tokenId, amount, "");
        } else {
            revert("assetType");
        }
    }

    /// Pull payment of bonds and rewards credited to msg.sender.
    function claim() external nonReentrant {
        uint256 a = owed[msg.sender];
        require(a > 0, "nothing");
        owed[msg.sender] = 0; // zero before the call
        bonded -= a;
        emit Claimed(msg.sender, a);
        (bool ok,) = msg.sender.call{value: a}("");
        require(ok, "transfer");
    }

    // ---------------- checkpoints ----------------
    /// M is recomputed on chain from the header; k must equal the QROM rule ceil(260 / log2(Ws/Wp)) exactly.
    function propose(Header calldata h, bytes32 rSig, uint64 Ws, uint64 k, bytes32 cCert) external payable returns (uint256 id) {
        require(msg.value == BOND_R, "bond");
        bonded += msg.value;
        require(h.e == lastFinal + 1, "epoch");
        require(h.Wnext >= 3 && h.Nnext >= 1 && h.Nnext <= (uint64(1) << 32), "next set");
        uint64 Wp_ = Wp;
        require(Ws <= W && uint256(Ws) * 10 >= uint256(Wp_) * 11, "Ws range");
        uint256 l = log2fp((uint256(Ws) << 64) / Wp_);
        require(k > 0 && k <= KMAX && uint256(k) * l >= TARGET_FP && uint256(k - 1) * l < TARGET_FP, "k");
        uint8 cd = 0; while ((uint256(1) << cd) < k) cd++;
        id = ++nProps;
        Proposal storage c = props[id];
        c.M = checkpointMsg(h, lastM);
        c.omega = h.omega; c.rAttNext = h.rAttNext; c.rAtt = rAtt; c.rSig = rSig; c.cCert = cCert;
        c.e = uint64(h.e); c.Ws = Ws; c.k = k; c.proposedAt = uint64(block.timestamp); c.cDepth = cd; c.status = 1;
        c.relayer = msg.sender; c.W = W; c.depth = depth; c.Wp = Wp_; c.N = N; c.Wnext = h.Wnext; c.Nnext = h.Nnext;
        emit Proposed(id, h.e, c.M);
    }

    function challenge(uint256 id, uint64 j) external payable {
        Proposal storage c = props[id];
        require(c.status == 1 && block.timestamp < challengeDeadline(id) && j < c.k, "closed");
        require(msg.value == BOND_C && chals[id][j].state == 0, "bond/dup");
        bonded += msg.value;
        uint64 dl = uint64(block.timestamp) + D_RESP;
        chals[id][j] = Challenge(msg.sender, dl, 1);
        c.open++;
        emit Challenged(id, j, msg.sender, dl);
    }

    /// Open-all: demand that every committed record be posted (as calldata) within D_OPEN. No bond; once per proposal.
    function challengeAll(uint256 id) external {
        Proposal storage c = props[id];
        require(c.status == 1 && block.timestamp < challengeDeadline(id) && !c.allUsed, "closed");
        c.allUsed = true; c.allPending = true; c.openDeadline = uint64(block.timestamp) + D_OPEN; c.allChallenger = msg.sender;
        emit OpenAllRequested(id, msg.sender, c.openDeadline);
    }

    /// Anyone posts committed records; only membership in C_cert is checked (Local is not evaluated here).
    function postRecords(uint256 id, Record[] calldata rs) external {
        Proposal storage c = props[id];
        require(c.status == 1 && c.allPending && block.timestamp <= c.openDeadline, "not open");
        uint256 n = c.nPosted;
        for (uint256 i = 0; i < rs.length; i++) {
            uint256 j = rs[i].j;
            require(j < c.k && _committed(c, rs[i]), "not committed");
            uint256 bit = uint256(1) << (j & 255);
            uint256 word = posted[id][j >> 8];
            if (word & bit != 0) continue; // duplicate (e.g. concurrent posters)
            posted[id][j >> 8] = word | bit; n++;
        }
        c.nPosted = uint32(n);
        emit RecordsPosted(id, uint32(n), n == c.k);
        if (n == c.k) { c.allPending = false; c.postedAt = uint64(block.timestamp); }
    }

    function timeoutAll(uint256 id) external {
        Proposal storage c = props[id];
        require(c.status == 1 && c.allPending && block.timestamp > c.openDeadline, "no timeout");
        _reject(id, c.allChallenger, BOND_R);
    }

    /// Answer a coin challenge with the committed record; one ML-DSA verification on chain. Callable by anyone.
    function respond(uint256 id, Record calldata r, address pkAddr) external {
        Proposal storage c = props[id];
        Challenge storage ch = chals[id][r.j];
        require(c.status == 1 && ch.state == 1 && block.timestamp <= ch.deadline, "no challenge");
        require(_committed(c, r), "not committed");
        if (!_localCore(c, r, true)) {
            ch.state = 3; emit Answered(id, r.j, false); _reject(id, ch.challenger, BOND_R + BOND_C); return;
        }
        require(pkAddr.codehash == r.pkHash, "pk");
        if (!mldsa.verify(abi.encodePacked(pkAddr), abi.encodePacked(c.M), r.sig, "")) {
            ch.state = 3; emit Answered(id, r.j, false); _reject(id, ch.challenger, BOND_R + BOND_C); return;
        }
        ch.state = 2; c.open--;
        owed[c.relayer] += BOND_C;
        emit Answered(id, r.j, true);
    }

    /// Anyone may reject a checkpoint whose challenge was not answered in time.
    function timeout(uint256 id, uint64 j) external {
        Challenge storage ch = chals[id][j];
        require(props[id].status == 1 && ch.state == 1 && block.timestamp > ch.deadline, "no timeout");
        ch.state = 3;
        _reject(id, ch.challenger, BOND_R + BOND_C);
    }

    /// Challengers whose challenge was still open when the proposal was rejected recover their bond.
    function refundChallenge(uint256 id, uint64 j) external {
        Challenge storage ch = chals[id][j];
        require(props[id].status == 3 && ch.state == 1, "no refund");
        ch.state = 4;
        owed[ch.challenger] += BOND_C;
        emit ChallengeRefunded(id, j, ch.challenger);
    }

    function finalize(uint256 id) external {
        Proposal storage c = props[id];
        require(c.status == 1 && block.timestamp >= challengeDeadline(id), "window");
        require(c.open == 0 && !c.allPending, "open");
        if (c.e == lastFinal + 1) {
            c.status = 2; lastFinal = c.e; lastM = c.M; rAtt = c.rAttNext;
            _setSet(c.Wnext, c.Nnext);
            emit Finalized(id, c.e, c.M, c.omega, c.rAttNext, c.Wnext, c.Nnext);
        } else { c.status = 4; emit Stale(id); }
        owed[c.relayer] += BOND_R;
    }

    /// Direct (non-optimistic) verification of a full certificate, for comparison.
    function verifyDirect(uint256 id, Record[] calldata rs, address[] calldata pkAddrs) external view returns (bool) {
        Proposal storage c = props[id];
        require(c.status != 0 && rs.length == c.k && pkAddrs.length == rs.length, "count");
        uint256 n = c.N;
        uint256[] memory done = new uint256[]((n + 255) / 256);
        for (uint256 i = 0; i < rs.length; i++) {
            Record calldata r = rs[i];
            require(r.j == i, "order");
            uint256 p = r.pos;
            if (p >= n || r.sig.length != SIGLEN) return false;
            bool fresh = (done[p >> 8] >> (p & 255)) & 1 == 0;
            if (fresh) done[p >> 8] |= uint256(1) << (p & 255);
            else {
                uint256 t = i; while (rs[--t].pos != p) {}
                if (rs[t].w != r.w || rs[t].L != r.L || rs[t].pkHash != r.pkHash) return false;
            }
            if (!_localCore(c, r, fresh)) return false;
            if (fresh && (pkAddrs[i].codehash != r.pkHash
                || !mldsa.verify(abi.encodePacked(pkAddrs[i]), abi.encodePacked(c.M), r.sig, ""))) return false;
        }
        return true;
    }

    // ---------------- internals ----------------
    function _safeTransfer(address token, address to, uint256 amount) internal {
        require(token.code.length > 0, "erc20 code"); // a call to an address without code succeeds and moves nothing
        (bool ok, bytes memory ret) = token.call(abi.encodeWithSelector(IERC20Minimal.transfer.selector, to, amount));
        require(ok && (ret.length == 0 || abi.decode(ret, (bool))), "erc20 transfer");
    }

    function _safeTransferFrom(address token, address from, address to, uint256 amount) internal {
        (bool ok, bytes memory ret) = token.call(abi.encodeWithSelector(IERC20Minimal.transferFrom.selector, from, to, amount));
        require(ok && (ret.length == 0 || abi.decode(ret, (bool))), "erc20 transferFrom");
    }

    function _setSet(uint64 w, uint64 n) internal {
        uint8 d = 0; while ((uint256(1) << d) < n) d++;
        W = w; Wp = w / 3; N = n; depth = d;
    }

    function _reject(uint256 id, address to, uint256 amount) internal {
        props[id].status = 3;
        owed[to] += amount;
        emit Rejected(id, to);
    }

    function _committed(Proposal storage c, Record calldata r) internal view returns (bool) {
        if (r.certPath.length != c.cDepth) return false;
        bytes32 leaf = keccak256(abi.encode(r.j, r.pos, r.pkHash, r.w, keccak256(r.sig), r.L,
            keccak256(abi.encodePacked(r.sigPath)), keccak256(abi.encodePacked(r.attPath))));
        return _climb(leaf, r.j, r.certPath) == c.cCert;
    }

    function _localCore(Proposal storage c, Record calldata r, bool full) internal view returns (bool) {
        if (r.j >= c.k || r.pos >= c.N || r.w == 0 || uint256(r.L) + r.w > c.Ws) return false;
        uint256 coin = uint256(uint128(bytes16(keccak256(abi.encodePacked(
            "CCOK-COIN-v2", r.j, c.rSig, c.rAtt, c.Ws, c.Wp, c.N, c.M))))) % c.Ws;
        if (coin < r.L || coin >= uint256(r.L) + r.w) return false;
        if (!full) return true;
        uint256 d = c.depth;
        if (r.sig.length != SIGLEN || r.sigPath.length != d || r.attPath.length != d) return false;
        bytes32 sigLeaf = keccak256(abi.encodePacked(bytes1(0x00), bytes1(0x01), r.sig, r.L));
        if (_climb(sigLeaf, r.pos, r.sigPath) != c.rSig) return false;
        bytes32 attLeaf = keccak256(abi.encodePacked(bytes1(0x00), r.pkHash, r.w));
        return _climb(attLeaf, r.pos, r.attPath) == c.rAtt;
    }

    function _climb(bytes32 leaf, uint256 idx, bytes32[] calldata path) internal pure returns (bytes32 node) {
        node = leaf;
        for (uint256 i = 0; i < path.length; i++) {
            node = (idx & 1) == 0 ? keccak256(abi.encodePacked(bytes1(0x01), node, path[i]))
                                  : keccak256(abi.encodePacked(bytes1(0x01), path[i], node));
            idx >>= 1;
        }
    }

    /// log2(x / 2^64) in 64.64 fixed point, truncated at every step (never above the true value). pqcert, pycert and
    /// gen_vectors.py port this function bit for bit, so every verifier derives the same k from (Ws, Wp).
    function log2fp(uint256 x) public pure returns (uint256 r) {
        require(x >= 1 << 64, "x<1");
        uint256 n = 0; uint256 y = x >> 64;
        while (y > 1) { y >>= 1; n++; }
        r = n << 64; y = x >> n;
        for (uint256 i = 0; i < 64; i++) {
            y = (y * y) >> 64;
            if (y >= 2 << 64) { y >>= 1; r |= uint256(1) << (63 - i); }
        }
    }
}
