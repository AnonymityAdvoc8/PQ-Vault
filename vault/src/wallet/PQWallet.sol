// SPDX-License-Identifier: MIT
// PQWallet: per-user post-quantum smart contract wallet authenticated by ML-DSA (FIPS 204).
// Supports ETH, ERC-20, ERC-721, ERC-1155, arbitrary calls, batched execution, key rotation,
// and ERC-4337 v0.7 Account Abstraction (IAccount). NOT AUDITED.
//
// Optional guardian recovery: the ML-DSA key may appoint one guardian (any address). The guardian can do one thing:
// propose a new ML-DSA key, which takes effect after a veto window unless the current key cancels it. A guardian
// that is an ECDSA account is only as strong as the owner's attention after Q-day: prefer another PQWallet as
// guardian, a long window, and an alert on GuardianSet and RecoveryProposed. Signing software must decode calls whose
// target is the wallet itself: a signed setGuardian hands the wallet to that guardian after the window. Recovery
// replaces a lost key; it does not help against a stolen one, whose holder can veto and remove the guardian.
pragma solidity ^0.8.25;

import {IMLDSA} from "../interfaces/IMLDSA.sol";
import {IAccount, PackedUserOperation} from "../interfaces/IERC4337.sol";

contract PQWallet is IAccount {
    struct Call {
        address target;
        uint256 value;
        bytes data;
    }

    uint256 internal constant SIG_VALIDATION_SUCCESS = 0;
    uint256 internal constant SIG_VALIDATION_FAILED = 1;

    IMLDSA public immutable mldsa;
    address public immutable entryPoint;
    address public pkAddr;   // SSTORE2 pointer holding the expanded ML-DSA public key
    bytes32 public pkHash;   // EXTCODEHASH of pkAddr
    uint256 public nonce;    // direct-execution nonce (ERC-4337 nonces are managed by EntryPoint)

    uint64 public constant MIN_RECOVERY_DELAY = 2 days;
    uint64 public constant MAX_RECOVERY_DELAY = 365 days;
    address public guardian;          // address(0): recovery disabled
    uint64 public recoveryDelay;      // veto window applied to the next proposal
    address public pendingPkAddr;     // proposed key; address(0): no proposal pending
    bytes32 public pendingPkHash;
    uint64 public recoveryReadyAt;

    uint256 private _locked = 1;

    event GuardianSet(address indexed guardian, uint64 recoveryDelay);
    event RecoveryProposed(address indexed guardian, address indexed newPkAddr, uint64 readyAt);
    event RecoveryCancelled(address indexed newPkAddr); // vetoed, or dropped by a rotation or a guardian change
    event RecoveryFinalized(address indexed newPkAddr);
    event Received(address indexed from, uint256 amount);
    event Executed(uint256 indexed nonce, address indexed target, uint256 value, bytes data);
    event ExecutedBatch(uint256 indexed nonce, uint256 count);
    // EntryPoint executions carry no direct nonce; the EntryPoint's UserOperationEvent identifies them.
    event ExecutedFromEntryPoint(address indexed target, uint256 value, bytes data);
    event ExecutedBatchFromEntryPoint(uint256 count);
    event KeyRotated(address indexed oldPkAddr, address indexed newPkAddr, bytes32 newPkHash);

    modifier nonReentrant() {
        require(_locked == 1, "reentrant");
        _locked = 2;
        _;
        _locked = 1;
    }

    /// Reached only through execute/executeBatch or the EntryPoint paths with target = this wallet, so only the
    /// ML-DSA key can authorize it.
    modifier onlySelf() {
        require(msg.sender == address(this), "only self");
        _;
    }

    modifier onlyEntryPoint() {
        require(entryPoint != address(0) && msg.sender == entryPoint, "only entryPoint");
        _;
    }

    constructor(IMLDSA _mldsa, address _entryPoint, address _pkAddr) {
        require(address(_mldsa) != address(0), "mldsa");
        bytes32 h = _pkAddr.codehash;
        require(_pkAddr.code.length > 0 && h != bytes32(0), "pk");
        mldsa = _mldsa;
        entryPoint = _entryPoint;
        pkAddr = _pkAddr;
        pkHash = h;
    }

    receive() external payable {
        emit Received(msg.sender, msg.value);
    }

    // ---------------- ERC-4337 IAccount ----------------
    /// Validate a UserOperation signature using ML-DSA and prefund EntryPoint if needed.
    function validateUserOp(
        PackedUserOperation calldata userOp,
        bytes32 userOpHash,
        uint256 missingAccountFunds
    ) external override onlyEntryPoint returns (uint256 validationData) {
        address pk = pkAddr;
        if (pk.codehash != pkHash) return SIG_VALIDATION_FAILED;
        // The verifier reverts on a malformed signature (e.g. a short dummy one during gas estimation);
        // ERC-4337 wants SIG_VALIDATION_FAILED for that, not a revert.
        try mldsa.verify(abi.encodePacked(pk), abi.encodePacked(userOpHash), userOp.signature, "") returns (bool ok) {
            validationData = ok ? SIG_VALIDATION_SUCCESS : SIG_VALIDATION_FAILED;
        } catch {
            validationData = SIG_VALIDATION_FAILED;
        }

        if (missingAccountFunds > 0) {
            (bool paid,) = payable(msg.sender).call{value: missingAccountFunds}("");
            (paid); // EntryPoint checks its own balance; ignore return per ERC-4337 spec
        }
    }

    /// Execute a single call from the ERC-4337 EntryPoint (signature already verified in validateUserOp).
    function executeFromEntryPoint(address target, uint256 value, bytes calldata data)
        external
        onlyEntryPoint
        nonReentrant
        returns (bytes memory result)
    {
        require(target != address(0), "target");
        (bool ok, bytes memory ret) = target.call{value: value}(data);
        if (!ok) _bubbleRevert(ret);
        emit ExecutedFromEntryPoint(target, value, data);
        return ret;
    }

    /// Execute a batch of calls from the ERC-4337 EntryPoint.
    function executeBatchFromEntryPoint(Call[] calldata calls)
        external
        onlyEntryPoint
        nonReentrant
        returns (bytes[] memory results)
    {
        require(calls.length > 0, "empty");
        results = new bytes[](calls.length);
        for (uint256 i = 0; i < calls.length; i++) {
            require(calls[i].target != address(0), "target");
            (bool ok, bytes memory ret) = calls[i].target.call{value: calls[i].value}(calls[i].data);
            if (!ok) _bubbleRevert(ret);
            results[i] = ret;
        }
        emit ExecutedBatchFromEntryPoint(calls.length);
    }

    /// Rotate the ML-DSA key from the ERC-4337 EntryPoint (requires proof-of-possession from newPkAddr).
    function rotateKeyFromEntryPoint(address newPkAddr, bytes calldata newKeySig) external onlyEntryPoint nonReentrant {
        uint256 n = nonce++;
        _rotateKey(newPkAddr, n, newKeySig);
    }

    // ---------------- direct execution digests ----------------
    function execDigest(
        address target,
        uint256 value,
        bytes calldata data,
        uint256 _nonce,
        uint64 deadline
    ) public view returns (bytes32) {
        return keccak256(abi.encode(
            "PQW-EXEC-v1",
            block.chainid,
            address(this),
            _nonce,
            deadline,
            target,
            value,
            keccak256(data)
        ));
    }

    function batchDigest(
        Call[] calldata calls,
        uint256 _nonce,
        uint64 deadline
    ) public view returns (bytes32) {
        bytes32[] memory callHashes = new bytes32[](calls.length);
        for (uint256 i = 0; i < calls.length; i++) {
            callHashes[i] = keccak256(abi.encode(calls[i].target, calls[i].value, keccak256(calls[i].data)));
        }
        return keccak256(abi.encode(
            "PQW-BATCH-v1",
            block.chainid,
            address(this),
            _nonce,
            deadline,
            keccak256(abi.encodePacked(callHashes))
        ));
    }

    function rotateDigest(
        address newPkAddr,
        uint256 _nonce,
        uint64 deadline
    ) public view returns (bytes32) {
        return keccak256(abi.encode(
            "PQW-ROTATE-v1",
            block.chainid,
            address(this),
            _nonce,
            deadline,
            newPkAddr
        ));
    }

    /// Proof-of-possession digest signed by newPkAddr to prove control of the new ML-DSA key.
    function rotatePoPDigest(address newPkAddr, uint256 _nonce) public view returns (bytes32) {
        return keccak256(abi.encode(
            "PQW-ROTATE-POP-v1",
            block.chainid,
            address(this),
            pkAddr,
            newPkAddr,
            _nonce
        ));
    }

    // ---------------- direct execution (no EntryPoint required) ----------------
    // A signed operation whose call reverts does not consume its nonce: anyone can submit it again until the
    // nonce moves or the deadline passes. Sign with a non-zero deadline; to cancel, execute another operation
    // (e.g. a zero-value call to the wallet itself) at the same nonce.
    function execute(
        address target,
        uint256 value,
        bytes calldata data,
        uint64 deadline,
        bytes calldata sig
    ) external nonReentrant returns (bytes memory result) {
        require(target != address(0), "target");
        uint256 n = nonce;
        bytes32 digest = execDigest(target, value, data, n, deadline);
        _verifyAndConsume(digest, deadline, sig);

        (bool ok, bytes memory ret) = target.call{value: value}(data);
        if (!ok) _bubbleRevert(ret);
        emit Executed(n, target, value, data);
        return ret;
    }

    function executeBatch(
        Call[] calldata calls,
        uint64 deadline,
        bytes calldata sig
    ) external nonReentrant returns (bytes[] memory results) {
        require(calls.length > 0, "empty");
        uint256 n = nonce;
        bytes32 digest = batchDigest(calls, n, deadline);
        _verifyAndConsume(digest, deadline, sig);

        results = new bytes[](calls.length);
        for (uint256 i = 0; i < calls.length; i++) {
            require(calls[i].target != address(0), "target");
            (bool ok, bytes memory ret) = calls[i].target.call{value: calls[i].value}(calls[i].data);
            if (!ok) _bubbleRevert(ret);
            results[i] = ret;
        }
        emit ExecutedBatch(n, calls.length);
    }

    /// Rotate the wallet's ML-DSA key: requires currentSig from pkAddr AND newKeySig (proof-of-possession) from newPkAddr.
    function rotateKey(
        address newPkAddr,
        uint64 deadline,
        bytes calldata currentSig,
        bytes calldata newKeySig
    ) external nonReentrant {
        uint256 n = nonce;
        bytes32 digest = rotateDigest(newPkAddr, n, deadline);
        _verifyAndConsume(digest, deadline, currentSig);
        _rotateKey(newPkAddr, n, newKeySig);
    }

    // ---------------- guardian recovery ----------------
    /// Appoint, replace or remove (address(0)) the guardian and set the veto window. Drops any pending proposal.
    function setGuardian(address newGuardian, uint64 delay) external onlySelf {
        if (newGuardian == address(0)) {
            delay = 0;
        } else {
            // the wallet or its EntryPoint as guardian could only act with the ML-DSA key: recovery in name only
            require(newGuardian != address(this) && newGuardian != entryPoint, "guardian");
            require(delay >= MIN_RECOVERY_DELAY && delay <= MAX_RECOVERY_DELAY, "delay");
        }
        _dropPending();
        guardian = newGuardian;
        recoveryDelay = delay;
        emit GuardianSet(newGuardian, delay);
    }

    /// Digest the proposed key signs to prove it exists and is held. Not bound to the direct nonce: the owner's own
    /// activity must not invalidate it, and replaying it only lets the guardian propose the same key again.
    function recoveryPoPDigest(address newPkAddr) public view returns (bytes32) {
        return keccak256(abi.encode("PQW-RECOVER-POP-v1", block.chainid, address(this), pkAddr, newPkAddr));
    }

    /// Guardian only: propose a new ML-DSA key. One proposal at a time, so the timer cannot be restarted.
    function proposeRecovery(address newPkAddr, bytes calldata newKeySig) external {
        require(guardian != address(0) && msg.sender == guardian, "only guardian");
        require(pendingPkAddr == address(0), "pending");
        require(newPkAddr != pkAddr, "same pk");
        bytes32 newHash = newPkAddr.codehash;
        require(newPkAddr.code.length > 0 && newHash != bytes32(0), "pk");
        require(
            mldsa.verify(abi.encodePacked(newPkAddr), abi.encodePacked(recoveryPoPDigest(newPkAddr)), newKeySig, ""),
            "bad new sig"
        );
        uint64 readyAt = uint64(block.timestamp) + recoveryDelay;
        pendingPkAddr = newPkAddr;
        pendingPkHash = newHash;
        recoveryReadyAt = readyAt;
        emit RecoveryProposed(msg.sender, newPkAddr, readyAt);
    }

    /// The current ML-DSA key vetoes the pending proposal. With nothing pending it does nothing instead of
    /// reverting: a reverted direct call keeps its nonce, and anyone could replay it later to veto a real recovery.
    function cancelRecovery() external onlySelf {
        _dropPending();
    }

    /// Anyone may complete a proposal the owner did not veto within the window.
    function finalizeRecovery() external {
        address newPk = pendingPkAddr;
        require(newPk != address(0), "no proposal");
        require(block.timestamp >= recoveryReadyAt, "window");
        bytes32 newHash = pendingPkHash;
        require(newPk.codehash == newHash, "pk changed");
        address oldPk = pkAddr;
        pendingPkAddr = address(0); // cleared here, not with _dropPending: this proposal was not cancelled
        pendingPkHash = bytes32(0);
        recoveryReadyAt = 0;
        pkAddr = newPk;
        pkHash = newHash;
        nonce++; // if newPk was the wallet's key before, its old signature for this nonce must not come back to life
        emit KeyRotated(oldPk, newPk, newHash);
        emit RecoveryFinalized(newPk);
    }

    // ---------------- token receiver hooks ----------------
    function onERC721Received(address, address, uint256, bytes calldata) external pure returns (bytes4) {
        return this.onERC721Received.selector;
    }

    function onERC1155Received(address, address, uint256, uint256, bytes calldata) external pure returns (bytes4) {
        return this.onERC1155Received.selector;
    }

    function onERC1155BatchReceived(
        address,
        address,
        uint256[] calldata,
        uint256[] calldata,
        bytes calldata
    ) external pure returns (bytes4) {
        return this.onERC1155BatchReceived.selector;
    }

    function supportsInterface(bytes4 interfaceId) external pure returns (bool) {
        return interfaceId == 0x01ffc9a7 // ERC165
            || interfaceId == 0x150b7a02 // ERC721Receiver
            || interfaceId == 0x4e2312e0; // ERC1155Receiver
    }

    // ---------------- internals ----------------
    function _rotateKey(address newPkAddr, uint256 _nonce, bytes calldata newKeySig) internal {
        require(newPkAddr != pkAddr, "same pk");
        bytes32 newHash = newPkAddr.codehash;
        require(newPkAddr.code.length > 0 && newHash != bytes32(0), "pk");
        bytes32 popDigest = rotatePoPDigest(newPkAddr, _nonce);
        require(mldsa.verify(abi.encodePacked(newPkAddr), abi.encodePacked(popDigest), newKeySig, ""), "bad new sig");
        address oldPk = pkAddr;
        _dropPending(); // a rotation by the current key overrides a guardian proposal
        pkAddr = newPkAddr;
        pkHash = newHash;
        emit KeyRotated(oldPk, newPkAddr, newHash);
    }

    function _dropPending() internal {
        address p = pendingPkAddr;
        if (p == address(0)) return;
        pendingPkAddr = address(0);
        pendingPkHash = bytes32(0);
        recoveryReadyAt = 0;
        emit RecoveryCancelled(p);
    }

    function _verifyAndConsume(bytes32 digest, uint64 deadline, bytes calldata sig) internal {
        require(deadline == 0 || block.timestamp <= deadline, "expired");
        address pk = pkAddr;
        require(pk.codehash == pkHash, "pk changed");
        require(mldsa.verify(abi.encodePacked(pk), abi.encodePacked(digest), sig, ""), "bad sig");
        nonce++;
    }

    function _bubbleRevert(bytes memory ret) internal pure {
        if (ret.length > 0) {
            assembly {
                revert(add(ret, 32), mload(ret))
            }
        }
        revert("call failed");
    }
}
