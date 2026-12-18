// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

import "forge-std/Test.sol";
import {IMLDSA} from "../src/interfaces/IMLDSA.sol";
import {PackedUserOperation} from "../src/interfaces/IERC4337.sol";
import {PQWallet} from "../src/wallet/PQWallet.sol";
import {PQWalletFactory} from "../src/wallet/PQWalletFactory.sol";

contract DummyPKStore {
    uint256 public constant DUMMY = 1;
}

contract RevertingMLDSA is IMLDSA {
    function verify(bytes memory, bytes memory, bytes memory, bytes memory) external pure returns (bool) {
        revert("sig length");
    }
}

contract WalletMockMLDSA is IMLDSA {
    mapping(address => mapping(bytes32 => bool)) public allowed;
    bool public enforceDigest;

    function setExpected(address pk, bytes32 d) external {
        enforceDigest = true;
        allowed[pk][d] = true;
    }

    function setAcceptAny() external {
        enforceDigest = false;
    }

    function verify(bytes memory pk, bytes memory m, bytes memory signature, bytes memory) external view returns (bool) {
        if (signature.length == 0) return false;
        if (!enforceDigest) return true;
        if (pk.length != 20 || m.length != 32) return false;
        address pkAddr;
        bytes32 digest;
        assembly {
            pkAddr := shr(96, mload(add(pk, 32)))
            digest := mload(add(m, 32))
        }
        return allowed[pkAddr][digest];
    }
}

contract WalletMockERC20 {
    mapping(address => uint256) public balanceOf;
    function mint(address to, uint256 amount) external { balanceOf[to] += amount; }
    function transfer(address to, uint256 amount) external returns (bool) {
        require(balanceOf[msg.sender] >= amount, "bal");
        balanceOf[msg.sender] -= amount;
        balanceOf[to] += amount;
        return true;
    }
}

contract WalletMockERC721 {
    mapping(uint256 => address) public ownerOf;
    function mint(address to, uint256 id) external { ownerOf[id] = to; }
    function safeTransferFrom(address from, address to, uint256 id) external {
        require(ownerOf[id] == from && msg.sender == from, "auth");
        ownerOf[id] = to;
        if (to.code.length > 0) {
            bytes4 ret = PQWallet(payable(to)).onERC721Received(msg.sender, from, id, "");
            require(ret == PQWallet.onERC721Received.selector, "erc721 receiver");
        }
    }
}

contract WalletMockERC1155 {
    mapping(address => mapping(uint256 => uint256)) public balanceOf;
    function mint(address to, uint256 id, uint256 amount) external { balanceOf[to][id] += amount; }
    function safeTransferFrom(address from, address to, uint256 id, uint256 value, bytes calldata data) external {
        require(from == msg.sender, "auth");
        require(balanceOf[from][id] >= value, "bal");
        balanceOf[from][id] -= value;
        balanceOf[to][id] += value;
        if (to.code.length > 0) {
            bytes4 ret = PQWallet(payable(to)).onERC1155Received(msg.sender, from, id, value, data);
            require(ret == PQWallet.onERC1155Received.selector, "erc1155 receiver");
        }
    }
}

/// Malicious target that attempts to reenter PQWallet.execute during a call.
/// A contract the owner is tricked into calling: during the call it tries to take over recovery.
contract RecoveryHijacker {
    function attack(PQWallet wallet) external {
        wallet.setGuardian(address(this), 2 days);
    }
}

contract ReentrantTarget {
    PQWallet public wallet;
    bool public attempted;
    bool public reenterSucceeded;

    constructor(PQWallet _wallet) { wallet = _wallet; }

    function attack() external {
        if (!attempted) {
            attempted = true;
            try wallet.execute(address(this), 0, "", 0, hex"1234") {
                reenterSucceeded = true;
            } catch {}
        }
    }
}

contract PQWalletTest is Test {
    WalletMockMLDSA mldsa;
    DummyPKStore pk1;
    DummyPKStore pk2;
    PQWalletFactory factory;
    PQWallet wallet;

    WalletMockERC20 token;
    WalletMockERC721 nft;
    WalletMockERC1155 multi;

    address entryPoint = address(0xE007);
    address bob = address(0xB0B);
    bytes constant FAKE_SIG = hex"1234";

    function setUp() public {
        mldsa = new WalletMockMLDSA();
        pk1 = new DummyPKStore();
        pk2 = new DummyPKStore();
        factory = new PQWalletFactory();
        wallet = factory.createAccount(mldsa, entryPoint, address(pk1), bytes32(uint256(1)));

        token = new WalletMockERC20();
        nft = new WalletMockERC721();
        multi = new WalletMockERC1155();

        vm.deal(address(wallet), 5 ether);
    }

    function testConstructorGuards() public {
        vm.expectRevert("mldsa");
        new PQWallet(IMLDSA(address(0)), entryPoint, address(pk1));

        // EOA (no code) cannot be a pkAddr
        vm.expectRevert(bytes("pk"));
        new PQWallet(mldsa, entryPoint, address(0x1234));
    }

    function testValidateUserOpReturnsFailedWhenVerifierReverts() public {
        PQWallet w = new PQWallet(new RevertingMLDSA(), entryPoint, address(pk1));
        PackedUserOperation memory op;
        op.signature = FAKE_SIG;
        vm.prank(entryPoint);
        assertEq(w.validateUserOp(op, keccak256("h"), 0), 1);
    }

    function testFactoryPredictAndIdempotentCreate() public {
        bytes32 salt = bytes32(uint256(42));
        address predicted = factory.predictAddress(mldsa, entryPoint, address(pk1), salt);
        PQWallet deployed = factory.createAccount(mldsa, entryPoint, address(pk1), salt);
        assertEq(address(deployed), predicted);

        PQWallet again = factory.createAccount(mldsa, entryPoint, address(pk1), salt);
        assertEq(address(again), predicted);
    }

    function testERC4337ValidateUserOpAndExecute() public {
        token.mint(address(wallet), 500e18);
        bytes32 userOpHash = keccak256("mock-user-op-hash");
        mldsa.setExpected(address(pk1), userOpHash);

        PackedUserOperation memory op = PackedUserOperation({
            sender: address(wallet),
            nonce: 0,
            initCode: "",
            callData: "",
            accountGasLimits: bytes32(0),
            preVerificationGas: 0,
            gasFees: bytes32(0),
            paymasterAndData: "",
            signature: FAKE_SIG
        });

        vm.expectRevert("only entryPoint");
        wallet.validateUserOp(op, userOpHash, 0);

        uint256 epBefore = entryPoint.balance;
        vm.prank(entryPoint);
        uint256 res = wallet.validateUserOp(op, userOpHash, 0.05 ether);
        assertEq(res, 0);
        assertEq(entryPoint.balance - epBefore, 0.05 ether);

        vm.prank(entryPoint);
        uint256 bad = wallet.validateUserOp(op, keccak256("wrong"), 0);
        assertEq(bad, 1);

        vm.prank(entryPoint);
        wallet.executeFromEntryPoint(
            address(token),
            0,
            abi.encodeWithSelector(WalletMockERC20.transfer.selector, bob, 125e18)
        );
        assertEq(token.balanceOf(bob), 125e18);
    }

    function testERC4337BatchAndKeyRotation() public {
        token.mint(address(wallet), 100e18);
        PQWallet.Call[] memory calls = new PQWallet.Call[](2);
        calls[0] = PQWallet.Call({target: bob, value: 0.2 ether, data: ""});
        calls[1] = PQWallet.Call({
            target: address(token),
            value: 0,
            data: abi.encodeWithSelector(WalletMockERC20.transfer.selector, bob, 50e18)
        });

        vm.expectRevert("only entryPoint");
        wallet.executeBatchFromEntryPoint(calls);

        vm.prank(entryPoint);
        wallet.executeBatchFromEntryPoint(calls);
        assertEq(bob.balance, 0.2 ether);
        assertEq(token.balanceOf(bob), 50e18);

        vm.expectRevert("only entryPoint");
        wallet.rotateKeyFromEntryPoint(address(pk2), FAKE_SIG);

        // Missing proof-of-possession from pk2 reverts
        vm.prank(entryPoint);
        vm.expectRevert("bad new sig");
        wallet.rotateKeyFromEntryPoint(address(pk2), "");

        // So does a signature that is not over the proof-of-possession digest (the mock checks digests from here on)
        mldsa.setExpected(address(pk2), keccak256("some other message"));
        vm.prank(entryPoint);
        vm.expectRevert("bad new sig");
        wallet.rotateKeyFromEntryPoint(address(pk2), FAKE_SIG);

        // Valid proof-of-possession from pk2 succeeds
        bytes32 pop = wallet.rotatePoPDigest(address(pk2), wallet.nonce());
        mldsa.setExpected(address(pk2), pop);
        vm.prank(entryPoint);
        wallet.rotateKeyFromEntryPoint(address(pk2), FAKE_SIG);
        assertEq(wallet.pkAddr(), address(pk2));
    }

    function testStandaloneModeDisablesEntryPoint() public {
        PQWallet standalone = factory.createAccount(mldsa, address(0), address(pk1), bytes32(uint256(99)));
        vm.prank(address(0));
        vm.expectRevert("only entryPoint");
        standalone.executeFromEntryPoint(bob, 0, "");
    }

    function testExecuteETHAndReplayProtection() public {
        uint64 dl = uint64(block.timestamp + 1 hours);
        bytes32 d = wallet.execDigest(bob, 1 ether, "", 0, dl);
        mldsa.setExpected(address(pk1), d);

        uint256 before = bob.balance;
        wallet.execute(bob, 1 ether, "", dl, FAKE_SIG);
        assertEq(bob.balance - before, 1 ether);
        assertEq(wallet.nonce(), 1);

        vm.expectRevert("bad sig");
        wallet.execute(bob, 1 ether, "", dl, FAKE_SIG);
    }

    function testExecuteExpiredReverts() public {
        vm.warp(1000);
        uint64 dl = uint64(block.timestamp - 1);
        bytes32 d = wallet.execDigest(bob, 1 ether, "", 0, dl);
        mldsa.setExpected(address(pk1), d);

        vm.expectRevert("expired");
        wallet.execute(bob, 1 ether, "", dl, FAKE_SIG);
    }

    function testRevertBubblingAndBatchAtomicity() public {
        token.mint(address(wallet), 10e18);

        // Single call bubbles exact revert string ("bal")
        bytes memory badTransfer = abi.encodeWithSelector(WalletMockERC20.transfer.selector, bob, 999e18);
        bytes32 d = wallet.execDigest(address(token), 0, badTransfer, 0, 0);
        mldsa.setExpected(address(pk1), d);
        vm.expectRevert(bytes("bal"));
        wallet.execute(address(token), 0, badTransfer, 0, FAKE_SIG);
        assertEq(wallet.nonce(), 0);

        // Batch: 1st call succeeds, 2nd reverts => entire batch rolls back including ETH transfer & nonce
        PQWallet.Call[] memory calls = new PQWallet.Call[](2);
        calls[0] = PQWallet.Call({target: bob, value: 1 ether, data: ""});
        calls[1] = PQWallet.Call({target: address(token), value: 0, data: badTransfer});
        bytes32 bd = wallet.batchDigest(calls, 0, 0);
        mldsa.setExpected(address(pk1), bd);

        uint256 bobBefore = bob.balance;
        vm.expectRevert(bytes("bal"));
        wallet.executeBatch(calls, 0, FAKE_SIG);
        assertEq(bob.balance, bobBefore);
        assertEq(wallet.nonce(), 0);
    }

    function testReentrancyBlocked() public {
        ReentrantTarget target = new ReentrantTarget(wallet);
        mldsa.setAcceptAny();
        wallet.execute(address(target), 0, abi.encodeWithSelector(ReentrantTarget.attack.selector), 0, FAKE_SIG);
        assertTrue(target.attempted());
        assertFalse(target.reenterSucceeded());
    }

    function testExecuteBatchETH_ERC20_ERC721_ERC1155() public {
        token.mint(address(wallet), 100e18);
        nft.mint(address(wallet), 7);
        multi.mint(address(wallet), 3, 25);

        PQWallet.Call[] memory calls = new PQWallet.Call[](4);
        calls[0] = PQWallet.Call({target: bob, value: 0.5 ether, data: ""});
        calls[1] = PQWallet.Call({
            target: address(token),
            value: 0,
            data: abi.encodeWithSelector(WalletMockERC20.transfer.selector, bob, 40e18)
        });
        calls[2] = PQWallet.Call({
            target: address(nft),
            value: 0,
            data: abi.encodeWithSelector(WalletMockERC721.safeTransferFrom.selector, address(wallet), bob, 7)
        });
        calls[3] = PQWallet.Call({
            target: address(multi),
            value: 0,
            data: abi.encodeWithSelector(WalletMockERC1155.safeTransferFrom.selector, address(wallet), bob, 3, 10, "")
        });

        bytes32 d = wallet.batchDigest(calls, 0, 0);
        mldsa.setExpected(address(pk1), d);

        wallet.executeBatch(calls, 0, FAKE_SIG);
        assertEq(bob.balance, 0.5 ether);
        assertEq(token.balanceOf(bob), 40e18);
        assertEq(nft.ownerOf(7), bob);
        assertEq(multi.balanceOf(bob, 3), 10);
        assertEq(wallet.nonce(), 1);
    }

    function testRotateKeyAndGuards() public {
        // Rotating to same key reverts
        bytes32 sameD = wallet.rotateDigest(address(pk1), 0, 0);
        mldsa.setExpected(address(pk1), sameD);
        vm.expectRevert("same pk");
        wallet.rotateKey(address(pk1), 0, FAKE_SIG, FAKE_SIG);

        // Rotating to EOA reverts
        bytes32 badD = wallet.rotateDigest(address(0x9999), 0, 0);
        mldsa.setExpected(address(pk1), badD);
        vm.expectRevert(bytes("pk"));
        wallet.rotateKey(address(0x9999), 0, FAKE_SIG, FAKE_SIG);

        // Rotating without valid proof-of-possession from pk2 reverts
        bytes32 d = wallet.rotateDigest(address(pk2), 0, 0);
        mldsa.setExpected(address(pk1), d);
        vm.expectRevert("bad new sig");
        wallet.rotateKey(address(pk2), 0, FAKE_SIG, FAKE_SIG);

        // Valid dual-signed rotation (currentSig from pk1 + newKeySig from pk2)
        bytes32 pop = wallet.rotatePoPDigest(address(pk2), 0);
        mldsa.setExpected(address(pk2), pop);
        wallet.rotateKey(address(pk2), 0, FAKE_SIG, FAKE_SIG);
        assertEq(wallet.pkAddr(), address(pk2));
        assertEq(wallet.pkHash(), address(pk2).codehash);
        assertEq(wallet.nonce(), 1);

        bytes32 d2 = wallet.execDigest(bob, 0.25 ether, "", 1, 0);
        mldsa.setExpected(address(pk2), d2);
        wallet.execute(bob, 0.25 ether, "", 0, FAKE_SIG);
        assertEq(bob.balance, 0.25 ether);
    }

    function _asOwner(bytes memory data) internal {
        wallet.execute(address(wallet), 0, data, 0, FAKE_SIG); // the mock accepts any non-empty signature
    }

    function testGuardianRecovery() public {
        address guardian = address(0x6A2D);
        uint64 delay = 30 days;

        // only the ML-DSA key (a self-call) appoints a guardian, and the window is bounded
        vm.expectRevert("only self");
        wallet.setGuardian(guardian, delay);
        vm.expectRevert("delay");
        _asOwner(abi.encodeCall(PQWallet.setGuardian, (guardian, 1 days)));
        vm.expectRevert("delay");
        _asOwner(abi.encodeCall(PQWallet.setGuardian, (guardian, 366 days)));
        vm.expectRevert("guardian");
        _asOwner(abi.encodeCall(PQWallet.setGuardian, (address(wallet), delay)));
        vm.expectRevert("guardian");
        _asOwner(abi.encodeCall(PQWallet.setGuardian, (entryPoint, delay)));
        // a veto with nothing pending is a no-op that still consumes its nonce, so it cannot be replayed later
        uint256 n = wallet.nonce();
        _asOwner(abi.encodeCall(PQWallet.cancelRecovery, ()));
        assertEq(wallet.nonce(), n + 1);
        _asOwner(abi.encodeCall(PQWallet.setGuardian, (guardian, delay)));
        assertEq(wallet.guardian(), guardian);

        // only the guardian proposes, and only with a proof-of-possession from the new key
        vm.expectRevert("only guardian");
        wallet.proposeRecovery(address(pk2), FAKE_SIG);
        mldsa.setExpected(address(pk1), bytes32(0)); // from here on the mock checks the digest
        vm.prank(guardian);
        vm.expectRevert("bad new sig");
        wallet.proposeRecovery(address(pk2), FAKE_SIG);
        mldsa.setExpected(address(pk2), wallet.recoveryPoPDigest(address(pk2)));
        vm.expectEmit(address(wallet));
        emit PQWallet.RecoveryProposed(guardian, address(pk2), uint64(block.timestamp) + delay);
        vm.prank(guardian);
        wallet.proposeRecovery(address(pk2), FAKE_SIG);

        // the guardian cannot restart the timer, move funds, or finish early
        vm.prank(guardian);
        vm.expectRevert("pending");
        wallet.proposeRecovery(address(pk2), FAKE_SIG);
        vm.prank(guardian);
        vm.expectRevert("only self");
        wallet.cancelRecovery();
        vm.prank(guardian);
        vm.expectRevert("only entryPoint");
        wallet.executeFromEntryPoint(guardian, 1 ether, "");
        vm.warp(block.timestamp + delay - 1);
        vm.expectRevert("window");
        wallet.finalizeRecovery();

        // the current key vetoes inside the window
        mldsa.setAcceptAny();
        _asOwner(abi.encodeCall(PQWallet.cancelRecovery, ()));
        assertEq(wallet.pendingPkAddr(), address(0));
        vm.expectRevert("no proposal");
        wallet.finalizeRecovery();

        // without a veto the proposal takes effect after the window
        vm.prank(guardian);
        wallet.proposeRecovery(address(pk2), FAKE_SIG);
        vm.warp(block.timestamp + delay);
        vm.recordLogs();
        wallet.finalizeRecovery();
        Vm.Log[] memory logs = vm.getRecordedLogs(); // KeyRotated only: a completed recovery is not reported as cancelled
        assertEq(logs.length, 2);
        assertEq(logs[0].topics[0], PQWallet.KeyRotated.selector);
        assertEq(logs[1].topics[0], PQWallet.RecoveryFinalized.selector);
        assertEq(wallet.pkAddr(), address(pk2));
        assertEq(wallet.pendingPkAddr(), address(0));

        // a guardian change drops a pending proposal; removing the guardian disables recovery
        vm.prank(guardian);
        wallet.proposeRecovery(address(pk1), FAKE_SIG);
        vm.expectEmit(address(wallet));
        emit PQWallet.RecoveryCancelled(address(pk1));
        _asOwner(abi.encodeCall(PQWallet.setGuardian, (address(0), 365 days)));
        assertEq(wallet.pendingPkAddr(), address(0));
        assertEq(wallet.recoveryDelay(), 0);
        vm.prank(guardian);
        vm.expectRevert("only guardian");
        wallet.proposeRecovery(address(pk1), FAKE_SIG);
    }

    function testOwnerRotationDropsPendingRecovery() public {
        address guardian = address(0x6A2D);
        _asOwner(abi.encodeCall(PQWallet.setGuardian, (guardian, 2 days)));
        // the mock checks digests here, so the proposal passes only with the proof-of-possession of pk2
        mldsa.setExpected(address(pk2), wallet.recoveryPoPDigest(address(pk2)));
        vm.prank(guardian);
        wallet.proposeRecovery(address(pk2), FAKE_SIG);
        bytes memory oldPoP = abi.encodePacked(wallet.recoveryPoPDigest(address(pk2)));
        DummyPKStore pk3 = new DummyPKStore();
        mldsa.setExpected(address(pk1), wallet.rotateDigest(address(pk3), wallet.nonce(), 0));
        mldsa.setExpected(address(pk3), wallet.rotatePoPDigest(address(pk3), wallet.nonce()));
        wallet.rotateKey(address(pk3), 0, FAKE_SIG, FAKE_SIG);
        assertEq(wallet.pkAddr(), address(pk3));
        vm.warp(block.timestamp + 2 days);
        vm.expectRevert("no proposal");
        wallet.finalizeRecovery();
        // the proof-of-possession names the key it replaces, so the one made before the rotation no longer verifies
        assertTrue(keccak256(oldPoP) != keccak256(abi.encodePacked(wallet.recoveryPoPDigest(address(pk2)))));
        vm.prank(guardian);
        vm.expectRevert("bad new sig");
        wallet.proposeRecovery(address(pk2), FAKE_SIG);
    }

    function testRecoveryThroughBatchAndEntryPoint() public {
        address guardian = address(0x6A2D);

        // a user operation with the wallet as target appoints the guardian; the longest window is accepted
        vm.prank(entryPoint);
        wallet.executeFromEntryPoint(address(wallet), 0, abi.encodeCall(PQWallet.setGuardian, (guardian, 365 days)));
        assertEq(wallet.guardian(), guardian);
        assertEq(wallet.recoveryDelay(), 365 days);

        // veto through an EntryPoint batch
        vm.prank(guardian);
        wallet.proposeRecovery(address(pk2), FAKE_SIG);
        PQWallet.Call[] memory calls = new PQWallet.Call[](1);
        calls[0] = PQWallet.Call(address(wallet), 0, abi.encodeCall(PQWallet.cancelRecovery, ()));
        vm.prank(entryPoint);
        wallet.executeBatchFromEntryPoint(calls);
        assertEq(wallet.pendingPkAddr(), address(0));

        // a rotation through the EntryPoint drops a pending proposal
        vm.prank(guardian);
        wallet.proposeRecovery(address(pk2), FAKE_SIG);
        DummyPKStore pk3 = new DummyPKStore();
        vm.prank(entryPoint);
        wallet.rotateKeyFromEntryPoint(address(pk3), FAKE_SIG);
        assertEq(wallet.pkAddr(), address(pk3));
        assertEq(wallet.pendingPkAddr(), address(0));

        // direct batch: veto and remove a hostile guardian in one signed operation
        vm.prank(guardian);
        wallet.proposeRecovery(address(pk2), FAKE_SIG);
        calls = new PQWallet.Call[](2);
        calls[0] = PQWallet.Call(address(wallet), 0, abi.encodeCall(PQWallet.cancelRecovery, ()));
        calls[1] = PQWallet.Call(address(wallet), 0, abi.encodeCall(PQWallet.setGuardian, (address(0), 0)));
        wallet.executeBatch(calls, 0, FAKE_SIG);
        assertEq(wallet.pendingPkAddr(), address(0));
        assertEq(wallet.guardian(), address(0));

        // a contract the owner calls through execute cannot reach the self-only functions
        RecoveryHijacker hijacker = new RecoveryHijacker();
        vm.expectRevert("only self");
        wallet.execute(address(hijacker), 0, abi.encodeCall(RecoveryHijacker.attack, (wallet)), 0, FAKE_SIG);
        assertEq(wallet.guardian(), address(0));
    }

    function testRecoveryKeyChecks() public {
        address guardian = address(0x6A2D);
        _asOwner(abi.encodeCall(PQWallet.setGuardian, (guardian, 2 days)));

        vm.startPrank(guardian);
        vm.expectRevert("same pk");
        wallet.proposeRecovery(address(pk1), FAKE_SIG);
        vm.expectRevert(bytes("pk"));
        wallet.proposeRecovery(address(0x9999), FAKE_SIG); // no code
        wallet.proposeRecovery(address(pk2), FAKE_SIG);
        vm.stopPrank();

        // the proposed key contract must still hold the code it had when it was proposed
        vm.etch(address(pk2), hex"00");
        vm.warp(block.timestamp + 2 days);
        vm.expectRevert("pk changed");
        wallet.finalizeRecovery();
        assertEq(wallet.pkAddr(), address(pk1));
    }

    function testSupportsInterfaceAndEmptyChecks() public {
        assertTrue(wallet.supportsInterface(0x01ffc9a7)); // ERC165
        assertTrue(wallet.supportsInterface(0x150b7a02)); // ERC721Receiver
        assertTrue(wallet.supportsInterface(0x4e2312e0)); // ERC1155Receiver
        assertFalse(wallet.supportsInterface(0xdeadbeef));

        vm.expectRevert("target");
        wallet.execute(address(0), 0, "", 0, FAKE_SIG);

        PQWallet.Call[] memory empty = new PQWallet.Call[](0);
        vm.expectRevert("empty");
        wallet.executeBatch(empty, 0, FAKE_SIG);
    }
}
