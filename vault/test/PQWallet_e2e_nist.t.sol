// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

import {Test, console} from "forge-std/Test.sol";
import {SSTORE2} from "sstore2/SSTORE2.sol";
import {ZKNOX_dilithium} from "../src/ZKNOX_dilithium.sol";
import {IMLDSA} from "../src/interfaces/IMLDSA.sol";
import {PackedUserOperation} from "../src/interfaces/IERC4337.sol";
import {PQWallet} from "../src/wallet/PQWallet.sol";
import {PQWalletFactory} from "../src/wallet/PQWalletFactory.sol";
import {PQVault} from "../src/PQVault.sol";

contract E2EMockERC20 {
    mapping(address => uint256) public balanceOf;
    function mint(address to, uint256 amount) external { balanceOf[to] += amount; }
    function transfer(address to, uint256 amount) external returns (bool) {
        require(balanceOf[msg.sender] >= amount, "bal");
        balanceOf[msg.sender] -= amount;
        balanceOf[to] += amount;
        return true;
    }
}

/// End-to-end test of PQWallet + PQWalletFactory + ERC-4337 validateUserOp against the real ZKNOX ML-DSA-44 verifier.
contract PQWalletE2ENistTest is Test {
    struct V {
        uint64 W; uint64 Wp; uint64 N; bytes32 M; bytes32 rAtt; bytes32 rSig; uint64 Ws; uint64 k; bytes32 cCert;
        uint32[] distinct; bytes[] pkdata; PQVault.Record[] records; bytes32 omega; address recipient; uint256 amount; uint64 nonce;
        uint256 windex; bytes32[] wpath; address vaultAddr; uint256 chainId;
        bytes32 hBlock; bytes32 stateRoot; bytes32 rAttNext; bytes32 bindRoot; uint64 Wnext; uint64 Nnext;
        bytes32 rSigBad; bytes32 cCertBad; PQVault.Record badRecord;
        bytes32 rAttBad; bytes32 cCertBadKey; PQVault.Record badKeyRecord; bytes garbage;
    }

    ZKNOX_dilithium mldsa;
    PQWalletFactory factory;
    PQWallet wallet;
    E2EMockERC20 token;

    address entryPoint = address(0xE007);
    address bob = address(0xB0B);

    address pkAddr;
    bytes32 signedMsg;
    bytes validSig;

    function setUp() public {
        V memory d = abi.decode(vm.readFileBinary("vault/vectors.bin"), (V));
        // Use the first real ML-DSA-44 key + signature from vectors.bin
        uint32 pos = d.records[0].pos;
        uint256 idx;
        for (uint256 i = 0; i < d.distinct.length; i++) {
            if (d.distinct[i] == pos) { idx = i; break; }
        }
        pkAddr = SSTORE2.write(d.pkdata[idx]);
        signedMsg = d.M;
        validSig = d.records[0].sig;

        mldsa = new ZKNOX_dilithium();
        factory = new PQWalletFactory();
        wallet = factory.createAccount(IMLDSA(address(mldsa)), entryPoint, pkAddr, bytes32(uint256(1)));
        token = new E2EMockERC20();
        vm.deal(address(wallet), 2 ether);
        token.mint(address(wallet), 1000e18);
    }

    function testE2E_ERC4337_RealMLDSA44_ValidateAndTransferERC20() public {
        PackedUserOperation memory op = PackedUserOperation({
            sender: address(wallet),
            nonce: 0,
            initCode: "",
            callData: abi.encodeWithSelector(
                PQWallet.executeFromEntryPoint.selector,
                address(token),
                0,
                abi.encodeWithSelector(E2EMockERC20.transfer.selector, bob, 250e18)
            ),
            accountGasLimits: bytes32(0),
            preVerificationGas: 0,
            gasFees: bytes32(0),
            paymasterAndData: "",
            signature: validSig
        });

        vm.prank(entryPoint);
        uint256 g0 = gasleft();
        uint256 validationData = wallet.validateUserOp(op, signedMsg, 0.01 ether);
        uint256 gasUsed = g0 - gasleft();
        console.log("GAS PQWallet.validateUserOp (real ZKNOX ML-DSA-44):", gasUsed);
        assertEq(validationData, 0, "valid ML-DSA-44 sig must pass");

        // EntryPoint executes the ERC-20 transfer
        vm.prank(entryPoint);
        wallet.executeFromEntryPoint(
            address(token),
            0,
            abi.encodeWithSelector(E2EMockERC20.transfer.selector, bob, 250e18)
        );
        assertEq(token.balanceOf(bob), 250e18);
        assertEq(token.balanceOf(address(wallet)), 750e18);
    }

    function testE2E_ERC4337_RealMLDSA44_TamperedHashFails() public {
        PackedUserOperation memory op = PackedUserOperation({
            sender: address(wallet),
            nonce: 0,
            initCode: "",
            callData: "",
            accountGasLimits: bytes32(0),
            preVerificationGas: 0,
            gasFees: bytes32(0),
            paymasterAndData: "",
            signature: validSig
        });

        bytes32 wrongHash = bytes32(uint256(signedMsg) ^ 1);
        vm.prank(entryPoint);
        uint256 validationData = wallet.validateUserOp(op, wrongHash, 0);
        assertEq(validationData, 1, "tampered userOpHash must fail validation");
    }
}
