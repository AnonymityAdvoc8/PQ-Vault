// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

import {Test, console} from "forge-std/Test.sol";
import {SSTORE2} from "sstore2/SSTORE2.sol";
import {ZKNOX_dilithium} from "../src/ZKNOX_dilithium.sol";
import {F1600Helper} from "./F1600Helper.sol";
import {PQVault, IMLDSA} from "../src/PQVault.sol";

// Shared deployment: PQVaultTest uses the attestor tree of the vector, PQVaultBadKeyTest one with a malformed key.
abstract contract PQVaultBase is Test {
    struct V {
        uint64 W; uint64 Wp; uint64 N; bytes32 M; bytes32 rAtt; bytes32 rSig; uint64 Ws; uint64 k; bytes32 cCert;
        uint32[] distinct; bytes[] pkdata; PQVault.Record[] records; bytes32 omega; address recipient; uint256 amount; uint64 nonce;
        uint256 windex; bytes32[] wpath; address vaultAddr; uint256 chainId;
        bytes32 hBlock; bytes32 stateRoot; bytes32 rAttNext; bytes32 bindRoot; uint64 Wnext; uint64 Nnext;
        // negative vectors: coin 0 committed to a record that fails only the ML-DSA check, and to a record whose
        // attestor leaf names a contract that is not an expanded key (for a vault deployed with rAttBad)
        bytes32 rSigBad; bytes32 cCertBad; PQVault.Record badRecord;
        bytes32 rAttBad; bytes32 cCertBadKey; PQVault.Record badKeyRecord; bytes garbage;
    }

    ZKNOX_dilithium mldsa;
    PQVault vault;
    V v;
    PQVault.Record[] neg;                            // neg[0] = bad signature, neg[1] = malformed key (see V)
    mapping(uint32 => address) pkAddr;
    address constant THIRD = address(0xBEEF);

    function _cdCost(bytes memory cd) internal pure returns (uint256 std, uint256 floor_) {
        uint256 z; for (uint256 i = 0; i < cd.length; i++) if (cd[i] == 0) z++;
        uint256 tokens = z + 4 * (cd.length - z);
        std = 4 * tokens; floor_ = 10 * tokens;
    }

    function _txTotal(bytes memory cd, uint256 exec) internal pure returns (uint256) {
        (uint256 std, uint256 fl) = _cdCost(cd);
        return 21000 + (std + exec > fl ? std + exec : fl);
    }

    function _report(string memory name, bytes memory cd, uint256 exec) internal pure {
        console.log(string.concat("GAS ", name, " exec/calldataBytes/txTotal:"), exec, cd.length, _txTotal(cd, exec));
    }

    function _vectors() internal view returns (V memory) { return abi.decode(vm.readFileBinary("vault/vectors.bin"), (V)); }

    function _setUp(V memory d, bytes32 attRoot) internal {
        v.W = d.W; v.Wp = d.Wp; v.N = d.N; v.M = d.M; v.rAtt = d.rAtt; v.rSig = d.rSig; v.Ws = d.Ws; v.k = d.k; v.cCert = d.cCert;
        v.omega = d.omega; v.recipient = d.recipient; v.amount = d.amount; v.nonce = d.nonce; v.windex = d.windex;
        v.vaultAddr = d.vaultAddr; v.chainId = d.chainId;
        v.hBlock = d.hBlock; v.stateRoot = d.stateRoot; v.rAttNext = d.rAttNext; v.bindRoot = d.bindRoot; v.Wnext = d.Wnext; v.Nnext = d.Nnext;
        v.rSigBad = d.rSigBad; v.cCertBad = d.cCertBad; v.rAttBad = d.rAttBad; v.cCertBadKey = d.cCertBadKey; v.garbage = d.garbage;
        for (uint256 i = 0; i < d.wpath.length; i++) v.wpath.push(d.wpath[i]);
        for (uint256 i = 0; i < d.records.length; i++) v.records.push(d.records[i]);
        neg.push(d.badRecord); neg.push(d.badKeyRecord);
        for (uint256 i = 0; i < d.distinct.length; i++) { v.distinct.push(d.distinct[i]); pkAddr[d.distinct[i]] = SSTORE2.write(d.pkdata[i]); }
        mldsa = new ZKNOX_dilithium(F1600Helper.deploy(vm));
        // fixed address so that withdrawal leaves (which bind address(this) and chainid) match the generated tree
        vm.chainId(d.chainId);
        deployCodeTo("PQVault.sol:PQVault", abi.encode(IMLDSA(address(mldsa)), attRoot, d.W, d.N), d.vaultAddr);
        vault = PQVault(d.vaultAddr);
        vm.deal(address(this), 100 ether);
        vm.deal(THIRD, 10 ether);
        vm.deal(address(vault), 10 ether);
    }

    receive() external payable {}

    function _hdr() internal view returns (PQVault.Header memory) {
        return PQVault.Header(1, v.hBlock, v.stateRoot, v.omega, v.rAttNext, v.bindRoot, v.Wnext, v.Nnext);
    }

    function _propose() internal returns (uint256 id) { id = _propose(_hdr(), v.rSig, v.cCert, true); }
    function _propose(bytes32 cCert, bool rep) internal returns (uint256 id) { id = _propose(_hdr(), v.rSig, cCert, rep); }
    function _propose(PQVault.Header memory h, bytes32 cCert, bool rep) internal returns (uint256 id) { id = _propose(h, v.rSig, cCert, rep); }

    function _propose(PQVault.Header memory h, bytes32 rSig, bytes32 cCert, bool rep) internal returns (uint256 id) {
        bytes memory cd = abi.encodeCall(PQVault.propose, (h, rSig, v.Ws, v.k, cCert));
        uint256 g = gasleft();
        id = vault.propose{value: 1 ether}(h, rSig, v.Ws, v.k, cCert);
        if (rep) _report("propose", cd, g - gasleft());
    }

    function _rec(uint64 j) internal view returns (PQVault.Record memory) { return v.records[j]; }

    // C_cert of the vector with the record of index r.j replaced by r (leaf as in PQVault._committed)
    function _certWith(PQVault.Record memory r) internal pure returns (bytes32 node) {
        node = keccak256(abi.encode(r.j, r.pos, r.pkHash, r.w, keccak256(r.sig), r.L,
            keccak256(abi.encodePacked(r.sigPath)), keccak256(abi.encodePacked(r.attPath))));
        uint256 idx = r.j;
        for (uint256 i = 0; i < r.certPath.length; i++) {
            node = (idx & 1) == 0 ? keccak256(abi.encodePacked(bytes1(0x01), node, r.certPath[i]))
                                  : keccak256(abi.encodePacked(bytes1(0x01), r.certPath[i], node));
            idx >>= 1;
        }
    }
}

contract PQVaultTest is PQVaultBase {
    function setUp() public { V memory d = _vectors(); _setUp(d, d.rAtt); }

    function testKeyRegistrationCost() public {
        V memory d = _vectors();
        uint256 g = gasleft(); SSTORE2.write(d.pkdata[0]); uint256 used = g - gasleft();
        console.log("GAS register expanded ML-DSA-44 key (SSTORE2) exec/bytes:", used, d.pkdata[0].length);
        // the line above is measured after decoding the whole vector file into memory, so it includes the memory
        // expansion of the test itself; the same call in a fresh frame does not
        (, uint256 clean) = new KeyRegistrar().write(d.pkdata[0]);
        console.log("GAS register expanded ML-DSA-44 key (SSTORE2), fresh call frame exec/bytes:", clean, d.pkdata[0].length);
    }

    function testHappyPathAndWithdraw() public {
        uint256 g = gasleft(); vault.deposit{value: 1 ether}(bytes32(uint256(42)));
        _report("deposit", abi.encodeCall(PQVault.deposit, (bytes32(uint256(42)))), g - gasleft());
        uint256 id = _propose();
        vm.warp(vm.getBlockTimestamp() + 7 days);
        g = gasleft(); vault.finalize(id);
        _report("finalize", abi.encodeCall(PQVault.finalize, (id)), g - gasleft());
        assertEq(vault.status(id), 2); assertEq(vault.lastFinal(), 1); assertEq(vault.rAtt(), v.rAttNext);
        assertEq(vault.msgOf(id), v.M); assertEq(vault.lastM(), v.M);   // on-chain M equals the signed M
        assertEq(vault.W(), v.Wnext); assertEq(vault.Wp(), v.Wnext / 3); assertEq(vault.N(), v.Nnext); assertEq(vault.depth(), 16);
        assertEq(vault.owed(address(this)), 1 ether);
        g = gasleft(); vault.claim();
        _report("claim", abi.encodeCall(PQVault.claim, ()), g - gasleft());
        assertEq(vault.owed(address(this)), 0);
        bytes32[] memory wp = v.wpath;
        bytes memory cd = abi.encodeCall(PQVault.withdraw, (id, payable(v.recipient), v.amount, v.nonce, v.windex, wp));
        g = gasleft(); vault.withdraw(id, payable(v.recipient), v.amount, v.nonce, v.windex, wp);
        _report("withdraw", cd, g - gasleft());
        assertEq(v.recipient.balance, v.amount);
    }

    // (g) a withdrawal leaf pays once
    function testWithdrawOnlyOnce() public {
        uint256 id = _propose();
        bytes32[] memory wp = v.wpath;
        vm.expectRevert(bytes("not final"));
        vault.withdraw(id, payable(v.recipient), v.amount, v.nonce, v.windex, wp);
        vm.warp(vm.getBlockTimestamp() + 7 days); vault.finalize(id);
        vm.expectRevert(bytes("bad proof")); // wrong index
        vault.withdraw(id, payable(v.recipient), v.amount, v.nonce, v.windex ^ 1, wp);
        vault.withdraw(id, payable(v.recipient), v.amount, v.nonce, v.windex, wp);
        assertEq(v.recipient.balance, v.amount);
        vm.expectRevert(bytes("spent"));
        vault.withdraw(id, payable(v.recipient), v.amount, v.nonce, v.windex, wp);
        assertEq(v.recipient.balance, v.amount);
    }

    function testDisputeHonestRelayer() public {
        uint256 id = _propose();
        uint64 j = 5;
        bytes memory cdc = abi.encodeCall(PQVault.challenge, (id, j));
        uint256 g = gasleft(); vault.challenge{value: 0.1 ether}(id, j);
        _report("challenge", cdc, g - gasleft());
        PQVault.Record memory r = _rec(j);
        bytes memory cd = abi.encodeCall(PQVault.respond, (id, r, pkAddr[r.pos]));
        g = gasleft(); vault.respond(id, r, pkAddr[r.pos]);
        _report("respond (one ML-DSA verify)", cd, g - gasleft());
        assertEq(vault.status(id), 1); // still pending: honest answer
        (uint32 open,,) = vault.openCount(id); assertEq(open, 0);
    }

    function testDisputeForgedRecordRejected() public {
        uint256 id = _propose(); uint64 j = 3;
        vault.challenge{value: 0.1 ether}(id, j);
        PQVault.Record memory r = _rec(j);
        r.sig[100] = r.sig[100] ^ 0x01; // tampered signature no longer matches C_cert
        vm.expectRevert(bytes("not committed"));
        vault.respond(id, r, pkAddr[r.pos]);
        vm.warp(vm.getBlockTimestamp() + 1 days + 1);
        vault.timeout(id, j);
        assertEq(vault.status(id), 3);
    }

    // (a) a third party answering with the committed record but a wrong key pointer reverts and never rejects
    function testThirdPartyWrongPkAddrReverts() public {
        uint256 id = _propose(); uint64 j = 7;
        vault.challenge{value: 0.1 ether}(id, j);
        PQVault.Record memory r = _rec(j);
        uint32 other = v.distinct[0] == r.pos ? v.distinct[1] : v.distinct[0];
        vm.prank(THIRD); vm.expectRevert(bytes("pk"));
        vault.respond(id, r, pkAddr[other]);          // another attestor's key
        vm.prank(THIRD); vm.expectRevert(bytes("pk"));
        vault.respond(id, r, address(0xdead));        // empty account
        assertEq(vault.status(id), 1);
        (,, uint8 st) = vault.chals(id, j); assertEq(st, 1);
        vm.prank(THIRD); vault.respond(id, r, pkAddr[r.pos]); // anyone can give the right answer
        (,, st) = vault.chals(id, j); assertEq(st, 2);
        assertEq(vault.status(id), 1);
    }

    // (b) a record whose sigPath differs from the committed one is not the committed record: revert
    function testTamperedSigPathReverts() public {
        uint256 id = _propose(); uint64 j = 9;
        vault.challenge{value: 0.1 ether}(id, j);
        PQVault.Record memory r = _rec(j);
        r.sigPath[0] = bytes32(uint256(r.sigPath[0]) ^ 1);
        vm.expectRevert(bytes("not committed"));
        vault.respond(id, r, pkAddr[r.pos]);
        r = _rec(j); r.attPath[3] = bytes32(0);
        vm.expectRevert(bytes("not committed"));
        vault.respond(id, r, pkAddr[r.pos]);
        r = _rec(j);
        bytes32[] memory longer = new bytes32[](r.certPath.length + 1);
        for (uint256 i = 0; i < r.certPath.length; i++) longer[i] = r.certPath[i];
        r.certPath = longer;
        vm.expectRevert(bytes("not committed"));
        vault.respond(id, r, pkAddr[r.pos]);
        assertEq(vault.status(id), 1);
    }

    // relayer committed (in C_cert) to a record that fails Local: answering it rejects the checkpoint
    function testCommittedBadRecordRejects() public {
        uint64 j = 11;
        PQVault.Record memory r = _rec(j);
        r.L = r.L + 1; // interval no longer matches R_sig
        uint256 id = _propose(_certWith(r), false);
        vm.prank(THIRD); vault.challenge{value: 0.1 ether}(id, j);
        vault.respond(id, r, pkAddr[r.pos]);
        assertEq(vault.status(id), 3);
        assertEq(vault.owed(THIRD), 1.1 ether);
        uint256 b = THIRD.balance;
        vm.prank(THIRD); vault.claim();
        assertEq(THIRD.balance, b + 1.1 ether); assertEq(vault.owed(THIRD), 0);
        vm.prank(THIRD); vm.expectRevert(bytes("nothing")); vault.claim();
    }

    // a committed record that passes every other check but whose signature does not verify: only step (4) rejects
    function testCommittedBadSignatureRejects() public {
        PQVault.Record memory r = neg[0]; uint32 p = r.pos;
        bytes memory vcd = abi.encodeCall(IMLDSA.verify, (abi.encodePacked(pkAddr[p]), abi.encodePacked(v.M), r.sig, ""));
        vm.mockCall(address(mldsa), vcd, abi.encode(true)); // a verifier that accepts anything: steps (1)-(3) all pass
        uint256 id = _propose(_hdr(), v.rSigBad, v.cCertBad, false);
        vault.challenge{value: 0.1 ether}(id, 0);
        vault.respond(id, r, pkAddr[p]);
        assertEq(vault.status(id), 1);
        (,, uint8 st) = vault.chals(id, 0); assertEq(st, 2);
        vm.clearMockedCalls();
        // the real verifier rejects the same answer
        id = _propose(_hdr(), v.rSigBad, v.cCertBad, false);
        vm.expectEmit(address(vault)); emit PQVault.Challenged(id, 0, address(this), uint64(vm.getBlockTimestamp()) + 1 days);
        vault.challenge{value: 0.1 ether}(id, 0);
        vm.expectEmit(address(vault)); emit PQVault.Answered(id, 0, false);
        vm.expectEmit(address(vault)); emit PQVault.Rejected(id, address(this));
        vault.respond(id, r, pkAddr[p]);
        assertEq(vault.status(id), 3);
        assertEq(vault.owed(address(this)), 1.2 ether);
    }

    // (c) finalize is blocked while a challenge is open and goes through once it is answered
    function testFinalizeBlockedWhileOpen() public {
        uint256 t0 = vm.getBlockTimestamp();
        uint256 id = _propose(); uint64 j = 2;
        vm.warp(t0 + 6 days + 12 hours);
        vault.challenge{value: 0.1 ether}(id, j);
        vm.warp(t0 + 7 days);
        vm.expectRevert(bytes("open"));
        vault.finalize(id);
        PQVault.Record memory r = _rec(j);
        vault.respond(id, r, pkAddr[r.pos]);
        vault.finalize(id);
        assertEq(vault.status(id), 2);
    }

    // (d) a late, unanswered challenge just before T_CH leads to rejection; finalize cannot win the race
    function testLateChallengeTimeout() public {
        uint256 t0 = vm.getBlockTimestamp();
        uint256 id = _propose(); uint64 j = 4;
        vm.warp(t0 + 7 days - 1);
        vm.prank(THIRD); vault.challenge{value: 0.1 ether}(id, j);
        vm.warp(t0 + 7 days);
        vm.expectRevert(bytes("closed"));
        vault.challenge{value: 0.1 ether}(id, 5);    // window closed for new challenges
        vm.expectRevert(bytes("open"));
        vault.finalize(id);
        vm.warp(t0 + 7 days - 1 + 1 days);
        vm.expectRevert(bytes("no timeout"));
        vault.timeout(id, j);                         // deadline not passed yet
        vm.expectRevert(bytes("open"));
        vault.finalize(id);
        vm.warp(t0 + 8 days);
        vault.timeout(id, j);
        assertEq(vault.status(id), 3);
        assertEq(vault.owed(THIRD), 1.1 ether);
        vm.expectRevert(bytes("window"));
        vault.finalize(id);
    }

    function _postAll(uint256 id) internal {
        uint256 k = v.records.length; uint256 i0 = 0; uint256 nTx = 0; uint256 totBytes = 0; uint256 totGas = 0; uint256 totExec = 0;
        while (i0 < k) {
            uint256 sz = 100; uint256 i1 = i0;   // selector + id + offset + length = 100 bytes
            while (i1 < k) { uint256 s = abi.encode(v.records[i1]).length; if (sz + s > 128 * 1024) break; sz += s; i1++; }
            PQVault.Record[] memory batch = new PQVault.Record[](i1 - i0);
            for (uint256 t = i0; t < i1; t++) batch[t - i0] = v.records[t];
            bytes memory cd = abi.encodeCall(PQVault.postRecords, (id, batch));
            assertLe(cd.length, 128 * 1024);
            vault.postRecords(id, batch);
            // callee gas only: a gasleft() delta here would include the harness's growing memory (ABI-encoding 128 KB batches)
            uint256 used = vm.lastCallGas().gasTotalUsed;
            _report(string.concat("postRecords batch ", vm.toString(nTx), " (", vm.toString(i1 - i0), " records)"), cd, used);
            nTx++; totBytes += cd.length; totGas += _txTotal(cd, used); totExec += used; i0 = i1;
        }
        console.log("OPENALL k / txs (<=128KB each) / total calldata bytes:", k, nTx, totBytes);
        console.log("OPENALL total exec gas / total tx gas (EIP-7623):", totExec, totGas);
    }

    // (e) open-all: post every committed record as calldata, in batches that fit a 128 KB transaction
    function testOpenAll() public {
        uint256 t0 = vm.getBlockTimestamp();
        uint256 id = _propose();
        vm.warp(t0 + 6 days);
        vm.prank(THIRD);
        uint256 g = gasleft(); vault.challengeAll(id);
        _report("challengeAll", abi.encodeCall(PQVault.challengeAll, (id)), g - gasleft());
        vm.expectRevert(bytes("closed"));
        vault.challengeAll(id);
        vm.warp(t0 + 6 days + 1 hours);
        vm.warp(t0 + 7 days);
        vm.expectRevert(bytes("open"));
        vault.finalize(id);                           // pending open-all blocks finalization
        vm.warp(t0 + 6 days + 1 hours);
        _postAll(id);
        uint256 k = v.records.length;
        (uint32 open, uint32 nPosted, bool allPending) = vault.openCount(id);
        assertEq(open, 0); assertEq(nPosted, k); assertFalse(allPending);
        uint256 dl = vault.challengeDeadline(id);
        assertEq(dl, t0 + 6 days + 1 hours + 2 days);
        vm.warp(t0 + 7 days);
        vm.expectRevert(bytes("window"));
        vault.finalize(id);                           // extended window still open
        vault.challenge{value: 0.1 ether}(id, 1);     // watchers can still challenge a posted index
        PQVault.Record memory r = _rec(1);
        vault.respond(id, r, pkAddr[r.pos]);
        vm.warp(dl);
        vault.finalize(id);
        assertEq(vault.status(id), 2);
    }

    function testOpenAllTimeout() public {
        uint256 id = _propose();
        vm.prank(THIRD); vault.challengeAll(id);
        PQVault.Record[] memory batch = new PQVault.Record[](10);
        for (uint256 t = 0; t < 10; t++) batch[t] = v.records[t];
        vault.postRecords(id, batch);
        vault.postRecords(id, batch);                 // duplicates are ignored
        (, uint32 nPosted,) = vault.openCount(id); assertEq(nPosted, 10);
        vm.warp(vm.getBlockTimestamp() + 1 days + 1);
        vm.expectRevert(bytes("not open"));
        vault.postRecords(id, batch);
        vault.timeoutAll(id);
        assertEq(vault.status(id), 3);
        assertEq(vault.owed(THIRD), 1 ether);
    }

    // (f) a rejected epoch can be re-proposed; a second proposal for a finalized epoch becomes stale
    function testReproposeAfterReject() public {
        uint256 id1 = _propose(); uint64 j = 6;
        vault.challenge{value: 0.1 ether}(id1, j);
        vm.warp(vm.getBlockTimestamp() + 1 days + 1);
        vault.timeout(id1, j);
        assertEq(vault.status(id1), 3);
        uint256 t1 = vm.getBlockTimestamp();
        uint256 id2 = _propose(v.cCert, false);
        uint256 id3 = _propose(v.cCert, false);      // competing proposal for the same epoch
        assertEq(id2, 2); assertEq(id3, 3); assertEq(vault.epochOf(id2), 1);
        vm.warp(t1 + 7 days);
        vault.finalize(id2);
        assertEq(vault.status(id2), 2); assertEq(vault.lastFinal(), 1);
        uint256 b = vault.owed(address(this));
        vault.finalize(id3);
        assertEq(vault.status(id3), 4); assertEq(vault.owed(address(this)), b + 1 ether);
        PQVault.Header memory h = _hdr();
        vm.expectRevert(bytes("epoch"));
        vault.propose{value: 1 ether}(h, v.rSig, v.Ws, v.k, v.cCert);
    }

    // review item 1: the header is bound to M. Substituting omega (same rSig/cCert) changes M,
    // so the honest records no longer satisfy Local / the signature check, and any challenge rejects.
    function testOmegaSubstitutionRejected() public {
        PQVault.Header memory h = _hdr();
        assertEq(vault.checkpointMsg(h, bytes32(0)), v.M);
        h.omega = keccak256("attacker withdrawal root");
        uint256 id = _propose(h, v.cCert, false);
        assertTrue(vault.msgOf(id) != v.M);
        uint64 j = 0;
        vm.prank(THIRD); vault.challenge{value: 0.1 ether}(id, j);
        PQVault.Record memory r = _rec(j);
        vault.respond(id, r, pkAddr[r.pos]);          // honest committed record: coin and/or ML-DSA check fails on M'
        assertEq(vault.status(id), 3);
        assertEq(vault.owed(THIRD), 1.1 ether);
        // every other header field is bound the same way
        PQVault.Header memory h2 = _hdr(); h2.rAttNext = bytes32(uint256(1));
        assertTrue(vault.checkpointMsg(h2, bytes32(0)) != v.M);
        h2 = _hdr(); h2.Wnext = v.Wnext + 1;
        assertTrue(vault.checkpointMsg(h2, bytes32(0)) != v.M);
        h2 = _hdr(); h2.e = 2;
        assertTrue(vault.checkpointMsg(h2, bytes32(0)) != v.M);
        assertTrue(vault.checkpointMsg(_hdr(), bytes32(uint256(1))) != v.M);
    }

    // review item 3: k must equal ceil(260 / log2(Ws/Wp)) exactly
    function testExactK() public {
        PQVault.Header memory h = _hdr();
        vm.expectRevert(bytes("k"));
        vault.propose{value: 1 ether}(h, v.rSig, v.Ws, v.k + 1, v.cCert);
        vm.expectRevert(bytes("k"));
        vault.propose{value: 1 ether}(h, v.rSig, v.Ws, v.k - 1, v.cCert);
        vault.propose{value: 1 ether}(h, v.rSig, v.Ws, v.k, v.cCert);
    }

    function testDirectVerification() public {
        uint256 id = _propose();
        PQVault.Record[] memory rs = v.records;
        address[] memory addrs = new address[](rs.length);
        for (uint256 i = 0; i < rs.length; i++) addrs[i] = pkAddr[rs[i].pos];
        bytes memory cd = abi.encodeCall(PQVault.verifyDirect, (id, rs, addrs));
        uint256 g = gasleft(); bool ok = vault.verifyDirect(id, rs, addrs); uint256 used = g - gasleft();
        assertTrue(ok);
        _report("verifyDirect (all coins)", cd, used);
        console.log("distinct reveals / coins:", v.distinct.length, rs.length);
    }

    // every state change is observable off chain
    function testEvents() public {
        vm.expectEmit(address(vault)); emit PQVault.Deposit(bytes32(uint256(42)), 1 ether);
        vault.deposit{value: 1 ether}(bytes32(uint256(42)));
        vm.expectEmit(address(vault)); emit PQVault.Proposed(1, 1, v.M);
        uint256 id = _propose();
        uint64 j = 3; PQVault.Record memory r = _rec(j);
        vm.expectEmit(address(vault)); emit PQVault.Challenged(id, j, address(this), uint64(vm.getBlockTimestamp()) + 1 days);
        vault.challenge{value: 0.1 ether}(id, j);
        vm.expectEmit(address(vault)); emit PQVault.Answered(id, j, true);
        vault.respond(id, r, pkAddr[r.pos]);
        vm.prank(THIRD);
        vm.expectEmit(address(vault)); emit PQVault.OpenAllRequested(id, THIRD, uint64(vm.getBlockTimestamp()) + 1 days);
        vault.challengeAll(id);
        uint256 k = v.records.length;
        PQVault.Record[] memory batch = new PQVault.Record[](10);
        for (uint256 t = 0; t < 10; t++) batch[t] = v.records[t];
        vm.expectEmit(address(vault)); emit PQVault.RecordsPosted(id, 10, false);
        vault.postRecords(id, batch);
        PQVault.Record[] memory rest = new PQVault.Record[](k - 10);
        for (uint256 t = 10; t < k; t++) rest[t - 10] = v.records[t];
        vm.expectEmit(address(vault)); emit PQVault.RecordsPosted(id, uint32(k), true);
        vault.postRecords(id, rest);
        uint256 id2 = _propose(v.cCert, false);     // competing proposal for the same epoch
        vm.warp(vault.challengeDeadline(id));
        vm.expectEmit(address(vault)); emit PQVault.Finalized(id, 1, v.M, v.omega, v.rAttNext, v.Wnext, v.Nnext);
        vault.finalize(id);
        vm.expectEmit(address(vault)); emit PQVault.Stale(id2);
        vault.finalize(id2);
        vm.expectEmit(address(vault)); emit PQVault.Claimed(address(this), 2.1 ether); // two bonds and one answered challenge
        vault.claim();
        bytes32[] memory wp = v.wpath;
        bytes32 leaf = keccak256(abi.encodePacked(bytes1(0x00), address(vault), block.chainid, v.recipient, v.amount, v.nonce));
        vm.expectEmit(address(vault)); emit PQVault.Withdrawn(leaf, id, v.recipient, v.amount);
        vault.withdraw(id, payable(v.recipient), v.amount, v.nonce, v.windex, wp);
    }

    // log2fp rounds down only: k on chain is never below k computed with 127 fractional bits (and at most one above)
    function testLog2NeverUnderCountsFuzz(uint64 wp, uint64 x) public view {
        wp |= 1;
        uint256 ws = uint256(wp) + uint256(x) % (3 * uint256(wp)) + (uint256(wp) + 9) / 10; // Ws/Wp in [1.1, 4.1)
        vm.assume(ws < 1 << 64);
        uint256 l = vault.log2fp((ws << 64) / wp);
        uint256 x127 = (ws << 127) / wp; uint256 z = x127 >> 127; uint256 n = 0;
        while (z > 1) { z >>= 1; n++; }
        uint256 y = x127 >> n; uint256 l127 = n << 127;
        for (uint256 i = 0; i < 127; i++) { y = y * y >> 127; if (y >= 2 << 127) { y >>= 1; l127 |= uint256(1) << (126 - i); } }
        uint256 target = vault.TARGET_FP();
        uint256 k = (target + l - 1) / l; uint256 k127 = ((target << 63) + l127 - 1) / l127;
        assertGe(k, k127); assertLe(k, k127 + 1);
    }

    function testLog2() public view {
        uint256 g = gasleft(); uint256 r = vault.log2fp((uint256(3) << 64)); uint256 used = g - gasleft();
        console.log("log2(3) * 1e6 and gas:", (r * 1e6) >> 64, used);
        assertEq(r, 0x195c01a39fbd6879f); // same constant in pqcert and pycert: one rule everywhere
        // the paper's ceiling is 261 for this pair; the truncated logarithm gives 262, here and off chain
        uint256 l = vault.log2fp((uint256(20047864220) << 64) / 10050588411);
        assertEq((vault.TARGET_FP() + l - 1) / l, 262);
    }

    // a challenge that is still open when the proposal is rejected on another index gets its bond back, once
    function testRefundChallenge() public {
        PQVault.Record memory bad = _rec(11); bad.L = bad.L + 1;
        uint256 id = _propose(_certWith(bad), false);
        vm.prank(THIRD); vault.challenge{value: 0.1 ether}(id, 5);
        vault.challenge{value: 0.1 ether}(id, 11);
        vm.prank(THIRD); vm.expectRevert(bytes("no refund")); vault.refundChallenge(id, 5); // nothing to refund yet
        vault.respond(id, bad, pkAddr[bad.pos]);     // rejects the proposal
        vm.expectRevert(bytes("no refund")); vault.refundChallenge(id, 11); // answered index: paid with the rejection
        assertEq(vault.owed(THIRD), 0);
        vm.expectEmit(address(vault)); emit PQVault.ChallengeRefunded(id, 5, THIRD);
        vault.refundChallenge(id, 5);                // anyone may ask; the bond goes to the challenger
        assertEq(vault.owed(THIRD), 0.1 ether);
        (,, uint8 st) = vault.chals(id, 5); assertEq(st, 4);
        vm.prank(THIRD); vm.expectRevert(bytes("no refund")); vault.refundChallenge(id, 5);
        assertEq(vault.owed(address(this)) + vault.owed(THIRD), 1.2 ether); // BOND_R and two BOND_C, all accounted for
        assertEq(address(vault).balance, 11.2 ether);
    }
}

// A vault whose attestor tree names a contract that is not an expanded ML-DSA key. M binds the vault address, so this
// needs its own deployment; the honest key pointers are not used here.
contract PQVaultBadKeyTest is PQVaultBase {
    function setUp() public { V memory d = _vectors(); _setUp(d, d.rAttBad); }

    // the committed record passes Local and names the malformed contract, so respond reaches the verifier: whether the
    // verifier reverts (challenge stays open, the deadline rejects) or returns false (rejected at once), the checkpoint fails
    function testMalformedKeyContractFailsClosed() public {
        uint256 id = _propose(_hdr(), v.rSig, v.cCertBadKey, false);
        uint64 j = 0; PQVault.Record memory r = neg[1];
        vm.prank(THIRD); vault.challenge{value: 0.1 ether}(id, j);
        address g = SSTORE2.write(v.garbage);
        assertEq(g.codehash, r.pkHash);
        try vault.respond(id, r, g) {
            assertEq(vault.status(id), 3);
        } catch {
            assertEq(vault.status(id), 1);
            (,, uint8 st) = vault.chals(id, j); assertEq(st, 1);
            vm.warp(vm.getBlockTimestamp() + 1 days + 1);
            vault.timeout(id, j);
            assertEq(vault.status(id), 3);
        }
        assertEq(vault.owed(THIRD), 1.1 ether);
    }
}

contract KeyRegistrar {
    function write(bytes memory data) external returns (address pointer, uint256 used) {
        uint256 g = gasleft(); pointer = SSTORE2.write(data); used = g - gasleft();
    }
}
