// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

import "forge-std/Test.sol";
import "../src/PQVaultV2.sol";

contract MockMLDSA is IMLDSA {
    bool public accept = true;
    function setAccept(bool v) external { accept = v; }
    function verify(bytes memory, bytes memory, bytes memory, bytes memory) external view returns (bool) {
        return accept;
    }
}

contract MockERC20 {
    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;
    uint256 public feeBps;

    constructor(uint256 _feeBps) { feeBps = _feeBps; }
    function mint(address to, uint256 amount) external { balanceOf[to] += amount; }
    function approve(address spender, uint256 amount) external returns (bool) {
        allowance[msg.sender][spender] = amount;
        return true;
    }
    function transfer(address to, uint256 amount) external returns (bool) {
        return _transfer(msg.sender, to, amount);
    }
    function transferFrom(address from, address to, uint256 amount) external returns (bool) {
        uint256 a = allowance[from][msg.sender];
        require(a >= amount, "allowance");
        allowance[from][msg.sender] = a - amount;
        return _transfer(from, to, amount);
    }
    function _transfer(address from, address to, uint256 amount) internal returns (bool) {
        require(balanceOf[from] >= amount, "bal");
        balanceOf[from] -= amount;
        uint256 fee = (amount * feeBps) / 10000;
        balanceOf[to] += (amount - fee);
        return true;
    }
}

/// Non-standard USDT-style ERC-20 that returns no boolean on transfer/transferFrom.
contract MockNoReturnERC20 {
    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;

    function mint(address to, uint256 amount) external { balanceOf[to] += amount; }
    function approve(address spender, uint256 amount) external { allowance[msg.sender][spender] = amount; }
    function transfer(address to, uint256 amount) external {
        require(balanceOf[msg.sender] >= amount, "bal");
        balanceOf[msg.sender] -= amount;
        balanceOf[to] += amount;
    }
    function transferFrom(address from, address to, uint256 amount) external {
        uint256 a = allowance[from][msg.sender];
        require(a >= amount, "allowance");
        allowance[from][msg.sender] = a - amount;
        require(balanceOf[from] >= amount, "bal");
        balanceOf[from] -= amount;
        balanceOf[to] += amount;
    }
}

contract MockERC721 {
    mapping(uint256 => address) public ownerOf;
    mapping(uint256 => address) public getApproved;

    function mint(address to, uint256 id) external { ownerOf[id] = to; }
    function approve(address to, uint256 id) external {
        require(ownerOf[id] == msg.sender, "not owner");
        getApproved[id] = to;
    }
    function safeTransferFrom(address from, address to, uint256 id) external {
        safeTransferFrom(from, to, id, "");
    }
    function safeTransferFrom(address from, address to, uint256 id, bytes memory data) public {
        require(ownerOf[id] == from && (msg.sender == from || getApproved[id] == msg.sender), "auth");
        ownerOf[id] = to;
        getApproved[id] = address(0);
        if (to.code.length > 0) {
            bytes4 ret = PQVaultV2(to).onERC721Received(msg.sender, from, id, data);
            require(ret == PQVaultV2.onERC721Received.selector, "erc721 receiver");
        }
    }
}

contract MockERC1155 {
    mapping(address => mapping(uint256 => uint256)) public balanceOf;
    mapping(address => mapping(address => bool)) public isApprovedForAll;

    function mint(address to, uint256 id, uint256 amount) external { balanceOf[to][id] += amount; }
    function setApprovalForAll(address op, bool ok) external { isApprovedForAll[msg.sender][op] = ok; }
    function safeTransferFrom(address from, address to, uint256 id, uint256 value, bytes calldata data) external {
        require(from == msg.sender || isApprovedForAll[from][msg.sender], "auth");
        require(balanceOf[from][id] >= value, "bal");
        balanceOf[from][id] -= value;
        balanceOf[to][id] += value;
        if (to.code.length > 0) {
            bytes4 ret = PQVaultV2(to).onERC1155Received(msg.sender, from, id, value, data);
            require(ret == PQVaultV2.onERC1155Received.selector, "erc1155 receiver");
        }
    }
    function safeBatchTransferFrom(
        address from,
        address to,
        uint256[] calldata ids,
        uint256[] calldata values,
        bytes calldata data
    ) external {
        require(from == msg.sender || isApprovedForAll[from][msg.sender], "auth");
        require(ids.length == values.length, "len");
        for (uint256 i = 0; i < ids.length; i++) {
            require(balanceOf[from][ids[i]] >= values[i], "bal");
            balanceOf[from][ids[i]] -= values[i];
            balanceOf[to][ids[i]] += values[i];
        }
        if (to.code.length > 0) {
            bytes4 ret = PQVaultV2(to).onERC1155BatchReceived(msg.sender, from, ids, values, data);
            require(ret == PQVaultV2.onERC1155BatchReceived.selector, "erc1155 batch receiver");
        }
    }
}

/// Malicious ETH recipient that tries to reenter PQVaultV2.withdrawAsset on receive(), with a second leaf that is
/// valid and unspent: only the reentrancy lock stops it.
contract ReentrantRecipient {
    PQVaultV2 public vault;
    uint256 public propId;
    bytes32[] public path;
    bool public attempted;
    bool public reenterSucceeded;

    constructor(PQVaultV2 _vault) { vault = _vault; }

    uint64 public nonce;

    function arm(uint256 _id, bytes32[] memory _path, uint64 _nonce) external {
        propId = _id;
        path = _path;
        nonce = _nonce;
    }

    receive() external payable {
        if (!attempted) {
            attempted = true;
            try vault.withdrawAsset(propId, 0, address(0), 0, payable(address(this)), 1 ether, nonce, 0, path) {
                reenterSucceeded = true;
            } catch {}
        }
    }
}

contract PQVaultV2Test is Test {
    PQVaultV2 vault;
    MockMLDSA mldsa;
    MockERC20 token;
    MockERC20 feeToken;
    MockNoReturnERC20 usdt;
    MockERC721 nft;
    MockERC1155 multi;

    address alice = address(0xA11CE);
    address bob = address(0xB0B);
    bytes32 constant BETA = keccak256("alice-pq-account");

    function setUp() public {
        mldsa = new MockMLDSA();
        vault = new PQVaultV2(mldsa, keccak256("rAtt0"), 1000, 10);
        token = new MockERC20(0);
        feeToken = new MockERC20(500); // 5% fee
        usdt = new MockNoReturnERC20();
        nft = new MockERC721();
        multi = new MockERC1155();

        vm.deal(alice, 10 ether);
        vm.deal(address(this), 20 ether);
    }

    function _rootFromSingleLeaf(bytes32 leaf, uint256 depth) internal pure returns (bytes32 root, bytes32[] memory path) {
        path = new bytes32[](depth);
        bytes32 cur = leaf;
        for (uint256 i = 0; i < depth; i++) {
            path[i] = bytes32(0);
            cur = keccak256(abi.encodePacked(bytes1(0x01), cur, path[i]));
        }
        root = cur;
    }

    function _proposeWithOmega(bytes32 omega) internal returns (uint256 id) {
        uint256 e = vault.lastFinal() + 1;
        PQVaultV2.Header memory h = PQVaultV2.Header({
            e: e,
            hBlock: keccak256("block"),
            stateRoot: keccak256("state"),
            omega: omega,
            rAttNext: keccak256("rAttNext"),
            bindRoot: keccak256("bind"),
            Wnext: 1000,
            Nnext: 10
        });
        uint256 l = vault.log2fp((uint256(1000) << 64) / 333);
        uint64 k = uint64((vault.TARGET_FP() + l - 1) / l);
        id = vault.propose{value: 1 ether}(h, keccak256("rSig"), 1000, k, keccak256("cCert"));
    }

    function _finalizeWithOmega(bytes32 omega) internal returns (uint256 id) {
        id = _proposeWithOmega(omega);
        vm.warp(block.timestamp + vault.T_CH());
        vault.finalize(id);
        assertEq(vault.status(id), 2);
    }

    function testDepositAndWithdrawERC20() public {
        token.mint(alice, 1000e18);
        vm.startPrank(alice);
        token.approve(address(vault), 400e18);
        vm.expectEmit(true, true, false, true);
        emit PQVaultV2.DepositERC20(BETA, address(token), 400e18);
        vault.depositERC20(BETA, address(token), 400e18);
        vm.stopPrank();
        assertEq(token.balanceOf(address(vault)), 400e18);

        bytes32 leaf = vault.assetLeaf(vault.ASSET_ERC20(), address(token), 0, bob, 250e18, 1);
        (bytes32 omega, bytes32[] memory path) = _rootFromSingleLeaf(leaf, vault.WDEPTH());
        uint256 id = _finalizeWithOmega(omega);

        vault.withdrawAsset(id, vault.ASSET_ERC20(), address(token), 0, payable(bob), 250e18, 1, 0, path);
        assertEq(token.balanceOf(bob), 250e18);
        assertEq(token.balanceOf(address(vault)), 150e18);

        uint8 erc20Type = vault.ASSET_ERC20();
        vm.expectRevert("spent");
        vault.withdrawAsset(id, erc20Type, address(token), 0, payable(bob), 250e18, 1, 0, path);
    }

    function testNoReturnUSDTStyleERC20() public {
        usdt.mint(alice, 500e6);
        vm.startPrank(alice);
        usdt.approve(address(vault), 500e6);
        vault.depositERC20(BETA, address(usdt), 500e6);
        vm.stopPrank();
        assertEq(usdt.balanceOf(address(vault)), 500e6);

        bytes32 leaf = vault.assetLeaf(vault.ASSET_ERC20(), address(usdt), 0, bob, 300e6, 2);
        (bytes32 omega, bytes32[] memory path) = _rootFromSingleLeaf(leaf, vault.WDEPTH());
        uint256 id = _finalizeWithOmega(omega);

        vault.withdrawAsset(id, vault.ASSET_ERC20(), address(usdt), 0, payable(bob), 300e6, 2, 0, path);
        assertEq(usdt.balanceOf(bob), 300e6);
    }

    function testFeeOnTransferERC20RecordsActualReceived() public {
        feeToken.mint(alice, 1000);
        vm.startPrank(alice);
        feeToken.approve(address(vault), 1000);
        vm.expectEmit(true, true, false, true);
        emit PQVaultV2.DepositERC20(BETA, address(feeToken), 950);
        vault.depositERC20(BETA, address(feeToken), 1000);
        vm.stopPrank();
        assertEq(feeToken.balanceOf(address(vault)), 950);
    }

    function testDepositAndWithdrawERC721() public {
        nft.mint(alice, 42);
        vm.startPrank(alice);
        nft.approve(address(vault), 42);
        vault.depositERC721(BETA, address(nft), 42);
        vm.stopPrank();
        assertEq(nft.ownerOf(42), address(vault));

        bytes32 leaf = vault.assetLeaf(vault.ASSET_ERC721(), address(nft), 42, bob, 1, 7);
        (bytes32 omega, bytes32[] memory path) = _rootFromSingleLeaf(leaf, vault.WDEPTH());
        uint256 id = _finalizeWithOmega(omega);

        vault.withdrawAsset(id, vault.ASSET_ERC721(), address(nft), 42, payable(bob), 1, 7, 0, path);
        assertEq(nft.ownerOf(42), bob);
    }

    function testDirectSafeTransferERC721WithBeta() public {
        nft.mint(alice, 99);
        vm.prank(alice);
        vm.expectEmit(true, true, true, true);
        emit PQVaultV2.DepositERC721(BETA, address(nft), 99);
        nft.safeTransferFrom(alice, address(vault), 99, abi.encode(BETA));
        assertEq(nft.ownerOf(99), address(vault));

        nft.mint(alice, 100);
        vm.prank(alice);
        vm.expectRevert(bytes("beta"));
        nft.safeTransferFrom(alice, address(vault), 100, "");
    }

    function testDepositAndWithdrawERC1155() public {
        multi.mint(alice, 7, 50);
        vm.startPrank(alice);
        multi.setApprovalForAll(address(vault), true);
        vault.depositERC1155(BETA, address(multi), 7, 30);
        vm.stopPrank();
        assertEq(multi.balanceOf(address(vault), 7), 30);

        bytes32 leaf = vault.assetLeaf(vault.ASSET_ERC1155(), address(multi), 7, bob, 12, 3);
        (bytes32 omega, bytes32[] memory path) = _rootFromSingleLeaf(leaf, vault.WDEPTH());
        uint256 id = _finalizeWithOmega(omega);

        vault.withdrawAsset(id, vault.ASSET_ERC1155(), address(multi), 7, payable(bob), 12, 3, 0, path);
        assertEq(multi.balanceOf(bob, 7), 12);
        assertEq(multi.balanceOf(address(vault), 7), 18);
    }

    function testDirectSafeBatchTransferERC1155() public {
        multi.mint(alice, 1, 10);
        multi.mint(alice, 2, 20);
        uint256[] memory ids = new uint256[](2);
        uint256[] memory vals = new uint256[](2);
        ids[0] = 1; ids[1] = 2;
        vals[0] = 4; vals[1] = 8;

        vm.prank(alice);
        multi.safeBatchTransferFrom(alice, address(vault), ids, vals, abi.encode(BETA));
        assertEq(multi.balanceOf(address(vault), 1), 4);
        assertEq(multi.balanceOf(address(vault), 2), 8);

        // Missing beta reverts
        vm.prank(alice);
        vm.expectRevert(bytes("beta"));
        multi.safeBatchTransferFrom(alice, address(vault), ids, vals, "");
    }

    function testWithdrawAssetETHAndReentrancyBlocked() public {
        vm.prank(alice);
        vault.deposit{value: 3 ether}(BETA);

        ReentrantRecipient attacker = new ReentrantRecipient(vault);
        bytes32 leaf = vault.assetLeaf(vault.ASSET_ETH(), address(0), 0, address(attacker), 1 ether, 9);
        (bytes32 omega, bytes32[] memory path) = _rootFromSingleLeaf(leaf, vault.WDEPTH());
        uint256 id = _finalizeWithOmega(omega);
        // a second payout to the attacker under another checkpoint: withdrawable, but not from inside the first one
        bytes32 leaf2 = vault.assetLeaf(vault.ASSET_ETH(), address(0), 0, address(attacker), 1 ether, 10);
        (bytes32 omega2, bytes32[] memory path2) = _rootFromSingleLeaf(leaf2, vault.WDEPTH());
        uint256 id2 = _finalizeWithOmega(omega2);
        attacker.arm(id2, path2, 10);

        vault.withdrawAsset(id, vault.ASSET_ETH(), address(0), 0, payable(address(attacker)), 1 ether, 9, 0, path);
        assertTrue(attacker.attempted());
        assertFalse(attacker.reenterSucceeded());
        assertEq(address(attacker).balance, 1 ether);
        assertFalse(vault.spent(leaf2));
        vault.withdrawAsset(id2, vault.ASSET_ETH(), address(0), 0, payable(address(attacker)), 1 ether, 10, 0, path2);
        assertEq(address(attacker).balance, 2 ether);
    }

    function testWithdrawValidationEdgeCases() public {
        vm.prank(alice);
        vault.deposit{value: 2 ether}(BETA);

        bytes32 leaf = vault.assetLeaf(vault.ASSET_ETH(), address(0), 0, bob, 1 ether, 1);
        (bytes32 omega, bytes32[] memory path) = _rootFromSingleLeaf(leaf, vault.WDEPTH());

        // Unfinalized proposal reverts
        uint256 pendingId = _proposeWithOmega(omega);
        vm.expectRevert("not final");
        vault.withdrawAsset(pendingId, 0, address(0), 0, payable(bob), 1 ether, 1, 0, path);

        // Finalize it
        vm.warp(block.timestamp + vault.T_CH());
        vault.finalize(pendingId);

        // Wrong proof reverts
        bytes32[] memory badPath = new bytes32[](vault.WDEPTH());
        badPath[0] = keccak256("wrong");
        vm.expectRevert("bad proof");
        vault.withdrawAsset(pendingId, 0, address(0), 0, payable(bob), 1 ether, 1, 0, badPath);

        // v1 withdraw (0x00 prefix) cannot spend a v2 assetLeaf (0x02 prefix)
        vm.expectRevert("bad proof");
        vault.withdraw(pendingId, payable(bob), 1 ether, 1, 0, path);

        // Zero recipient reverts
        vm.expectRevert("recipient");
        vault.withdrawAsset(pendingId, 0, address(0), 0, payable(address(0)), 1 ether, 1, 0, path);
    }

    function testWithdrawGuards() public {
        // ETH withdrawals cannot be paid out of bonds: the vault holds only the relayer's unclaimed bond
        bytes32 leaf = vault.assetLeaf(vault.ASSET_ETH(), address(0), 0, bob, 1 ether, 1);
        (bytes32 omega, bytes32[] memory path) = _rootFromSingleLeaf(leaf, vault.WDEPTH());
        uint256 id = _finalizeWithOmega(omega);
        assertEq(vault.bonded(), 1 ether);
        vm.expectRevert("bonds");
        vault.withdrawAsset(id, 0, address(0), 0, payable(bob), 1 ether, 1, 0, path);

        // v1 withdraw rejects a zero recipient and a zero amount before looking at the proof
        vm.expectRevert("params");
        vault.withdraw(id, payable(address(0)), 1 ether, 1, 0, path);
        vm.expectRevert("params");
        vault.withdraw(id, payable(bob), 0, 1, 0, path);

        // an ERC-20 leaf naming an address without code does not burn its nullifier
        address noCode = address(0xDEAD);
        leaf = vault.assetLeaf(vault.ASSET_ERC20(), noCode, 0, bob, 5, 2);
        (omega, path) = _rootFromSingleLeaf(leaf, vault.WDEPTH());
        id = _finalizeWithOmega(omega);
        vm.expectRevert("erc20 code");
        vault.withdrawAsset(id, 1, noCode, 0, payable(bob), 5, 2, 0, path);
        assertFalse(vault.spent(leaf));
    }

    function testInvalidAssetTypeReverts() public {
        bytes32 leaf = vault.assetLeaf(99, address(0), 0, bob, 1, 1);
        (bytes32 omega, bytes32[] memory path) = _rootFromSingleLeaf(leaf, vault.WDEPTH());
        uint256 id = _finalizeWithOmega(omega);

        vm.expectRevert("assetType");
        vault.withdrawAsset(id, 99, address(0), 0, payable(bob), 1, 1, 0, path);
    }

    function testZeroDepositsRevert() public {
        vm.expectRevert(bytes("zero"));
        vault.deposit{value: 0}(BETA);

        vm.expectRevert("params");
        vault.depositERC20(BETA, address(token), 0);

        vm.expectRevert("params");
        vault.depositERC1155(BETA, address(multi), 1, 0);
    }

    function testSupportsInterface() public view {
        assertTrue(vault.supportsInterface(0x01ffc9a7)); // ERC165
        assertTrue(vault.supportsInterface(0x150b7a02)); // ERC721Receiver
        assertTrue(vault.supportsInterface(0x4e2312e0)); // ERC1155Receiver
        assertFalse(vault.supportsInterface(0xdeadbeef));
    }
}
