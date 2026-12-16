// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {Test, Vm} from "forge-std/Test.sol";
import {QPipeRouter} from "../src/QPipeRouter.sol";

// ---------------------------------------------------------------- test tokens

/// ERC-20 in the OpenZeppelin v4 style: transferFrom emits Approval (allowance spent), then Transfer,
/// and returns true.
contract StandardToken {
    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;
    event Transfer(address indexed from, address indexed to, uint256 value);
    event Approval(address indexed owner, address indexed spender, uint256 value);

    function mint(address to, uint256 v) external { balanceOf[to] += v; }
    function approve(address s, uint256 v) external returns (bool) { allowance[msg.sender][s] = v; emit Approval(msg.sender, s, v); return true; }
    function transferFrom(address f, address t, uint256 v) external returns (bool) {
        require(allowance[f][msg.sender] >= v, "allowance");
        require(balanceOf[f] >= v, "balance");
        allowance[f][msg.sender] -= v;
        emit Approval(f, msg.sender, allowance[f][msg.sender]);
        balanceOf[f] -= v;
        balanceOf[t] += v;
        emit Transfer(f, t, v);
        return true;
    }
}

/// Tether-style token: transferFrom returns nothing; an optional fee goes to the owner first, then the
/// rest to the recipient (Ethereum USDT's fee is currently zero).
contract NoReturnFeeToken {
    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;
    address public owner = address(0xFEE);
    uint256 public feeBps;
    event Transfer(address indexed from, address indexed to, uint256 value);

    function setFee(uint256 bps) external { feeBps = bps; }
    function mint(address to, uint256 v) external { balanceOf[to] += v; }
    function approve(address s, uint256 v) external { allowance[msg.sender][s] = v; }
    function transferFrom(address f, address t, uint256 v) external {
        require(allowance[f][msg.sender] >= v && balanceOf[f] >= v);
        allowance[f][msg.sender] -= v;
        uint256 fee = v * feeBps / 10000;
        balanceOf[f] -= v;
        if (fee > 0) { balanceOf[owner] += fee; emit Transfer(f, owner, fee); }
        balanceOf[t] += v - fee;
        emit Transfer(f, t, v - fee);
    }
}

/// Returns false instead of reverting.
contract FalseToken {
    function transferFrom(address, address, uint256) external pure returns (bool) { return false; }
}

/// Returns raw data that is neither empty nor a 32-byte true.
contract OddReturnToken {
    uint256 public mode;
    function setMode(uint256 m) external { mode = m; }
    fallback() external {
        uint256 m = mode;
        assembly {
            mstore(0, 1)
            mstore(32, 1)
            switch m
            case 0 { mstore(0, 2) return(0, 32) }     // a "bool" that is neither 0 nor 1
            case 1 { return(0, 64) }                    // true followed by extra data
            default { return(0, 31) }                   // too short
        }
    }
}

// ---------------------------------------------------------------- tests

contract QPipeRouterTest is Test {
    QPipeRouter router;
    StandardToken usdc;
    NoReturnFeeToken usdt;

    address payer = address(0xB0B);
    address seller = address(0x5E11E2);
    bytes32 orderRef = keccak256("reservation 42");

    bytes32 constant TRANSFER_SIG = keccak256("Transfer(address,address,uint256)");
    bytes32 constant PAID_SIG = keccak256("Paid(bytes32,address,address,address,uint256)");

    function setUp() public {
        router = new QPipeRouter();
        usdc = new StandardToken();
        usdt = new NoReturnFeeToken();
        usdc.mint(payer, 1_000_000e6);
        usdt.mint(payer, 1_000_000e6);
        vm.startPrank(payer);
        usdc.approve(address(router), type(uint256).max);
        usdt.approve(address(router), type(uint256).max);
        vm.stopPrank();
    }

    // The two logs QPipe checks: the token's Transfer at index k and the router's Paid at k + 1.
    function _assertAdjacentLogs(address token, uint256 amount, bytes32 ref) internal view {
        Vm.Log[] memory logs = vm.getRecordedLogs();
        uint256 k = type(uint256).max;
        for (uint256 i = 0; i < logs.length; i++) {
            if (logs[i].emitter == address(router)) { k = i - 1; }
        }
        assertTrue(k != type(uint256).max, "no Paid log");
        assertEq(k + 2, logs.length, "Paid is the last log of the payment");

        Vm.Log memory t = logs[k];
        assertEq(t.emitter, token, "Transfer comes from the token");
        assertEq(t.topics.length, 3);
        assertEq(t.topics[0], TRANSFER_SIG);
        assertEq(t.topics[1], bytes32(uint256(uint160(payer))));
        assertEq(t.topics[2], bytes32(uint256(uint160(seller))));
        assertEq(abi.decode(t.data, (uint256)), amount);

        Vm.Log memory p = logs[k + 1];
        assertEq(p.emitter, address(router));
        assertEq(p.topics.length, 4, "three indexed fields + signature");
        assertEq(p.topics[0], PAID_SIG);
        assertEq(p.topics[1], ref, "orderRef");
        assertEq(p.topics[2], bytes32(uint256(uint160(payer))), "payer");
        assertEq(p.topics[3], bytes32(uint256(uint160(token))), "token");
        assertEq(p.data.length, 64, "seller and amount");
        (address s, uint256 a) = abi.decode(p.data, (address, uint256));
        assertEq(s, seller);
        assertEq(a, amount);
    }

    function test_PaysSellerAndEmitsPaid() public {
        vm.recordLogs();
        vm.prank(payer);
        router.pay(address(usdc), seller, 12_500_042, orderRef);
        assertEq(usdc.balanceOf(seller), 12_500_042);
        assertEq(usdc.balanceOf(payer), 1_000_000e6 - 12_500_042);
        assertEq(usdc.balanceOf(address(router)), 0, "router never holds funds");
        _assertAdjacentLogs(address(usdc), 12_500_042, orderRef);
    }

    function test_ApprovalBeforeTransferKeepsTransferNextToPaid() public {
        // StandardToken emits Approval first; the Transfer is still immediately before Paid
        vm.recordLogs();
        vm.prank(payer);
        router.pay(address(usdc), seller, 1e6, orderRef);
        Vm.Log[] memory logs = vm.getRecordedLogs();
        assertEq(logs.length, 3);
        assertEq(logs[0].topics[0], keccak256("Approval(address,address,uint256)"));
        assertEq(logs[1].topics[0], TRANSFER_SIG);
        assertEq(logs[2].topics[0], PAID_SIG);
    }

    function test_TokenWithoutReturnValue() public {
        vm.recordLogs();
        vm.prank(payer);
        router.pay(address(usdt), seller, 7_000_000, orderRef);
        assertEq(usdt.balanceOf(seller), 7_000_000);
        _assertAdjacentLogs(address(usdt), 7_000_000, orderRef);
    }

    function test_FeeOnTransferShowsTheShortfall() public {
        // With a fee the seller gets less than Paid says. QPipe compares both logs to the exact amount,
        // so such a payment is rejected rather than settled short.
        usdt.setFee(10); // 0.1%
        vm.recordLogs();
        vm.prank(payer);
        router.pay(address(usdt), seller, 1_000_000, orderRef);
        Vm.Log[] memory logs = vm.getRecordedLogs();
        assertEq(logs.length, 3);
        assertEq(logs[0].topics[2], bytes32(uint256(uint160(usdt.owner()))), "fee transfer comes first");
        assertEq(abi.decode(logs[1].data, (uint256)), 999_000, "seller's Transfer is next to Paid");
        (, uint256 paid) = abi.decode(logs[2].data, (address, uint256));
        assertEq(paid, 1_000_000);
    }

    function test_RevertsOnZeroSeller() public {
        vm.prank(payer);
        vm.expectRevert(QPipeRouter.ZeroSeller.selector);
        router.pay(address(usdc), address(0), 1e6, orderRef);
    }

    function test_RevertsOnZeroAmount() public {
        vm.prank(payer);
        vm.expectRevert(QPipeRouter.ZeroAmount.selector);
        router.pay(address(usdc), seller, 0, orderRef);
    }

    function test_RevertsOnNonContractToken() public {
        vm.prank(payer);
        vm.expectRevert(QPipeRouter.NotAContract.selector);
        router.pay(address(0x1234), seller, 1e6, orderRef);
    }

    function test_RevertsWhenTokenReturnsFalse() public {
        FalseToken f = new FalseToken();
        vm.prank(payer);
        vm.expectRevert(QPipeRouter.TransferFailed.selector);
        router.pay(address(f), seller, 1e6, orderRef);
    }

    function test_RevertsOnOddReturnData() public {
        OddReturnToken o = new OddReturnToken();
        vm.prank(payer);
        vm.expectRevert(QPipeRouter.TransferFailed.selector);
        router.pay(address(o), seller, 1e6, orderRef);
        o.setMode(1);
        vm.prank(payer);
        vm.expectRevert(QPipeRouter.TransferFailed.selector);
        router.pay(address(o), seller, 1e6, orderRef);
        o.setMode(2);
        vm.prank(payer);
        vm.expectRevert(QPipeRouter.TransferFailed.selector);
        router.pay(address(o), seller, 1e6, orderRef);
    }

    function test_RevertsWithoutAllowance() public {
        address stranger = address(0xCAFE);
        usdc.mint(stranger, 10e6);
        vm.prank(stranger);
        vm.expectRevert(QPipeRouter.TransferFailed.selector);
        router.pay(address(usdc), seller, 1e6, orderRef);
        assertEq(usdc.balanceOf(seller), 0);
    }

    function test_RevertsWhenAmountExceedsBalance() public {
        vm.prank(payer);
        vm.expectRevert(QPipeRouter.TransferFailed.selector);
        router.pay(address(usdt), seller, 1_000_001e6, orderRef);
    }

    function test_RejectsEther() public {
        vm.deal(payer, 1 ether);
        vm.prank(payer);
        (bool ok,) = address(router).call{value: 1}(
            abi.encodeCall(QPipeRouter.pay, (address(usdc), seller, 1e6, orderRef))
        );
        assertFalse(ok, "pay is not payable");
        (ok,) = address(router).call{value: 1}("");
        assertFalse(ok, "no receive / fallback");
        assertEq(address(router).balance, 0);
    }

    function test_SomeoneElsePayingAnOrderOnlyPaysTheSeller() public {
        // Paying with another order's reference is just paying that order: the payer field shows who paid.
        address other = address(0xA11CE);
        usdc.mint(other, 5e6);
        vm.prank(other);
        usdc.approve(address(router), 5e6);
        vm.recordLogs();
        vm.prank(other);
        router.pay(address(usdc), seller, 5e6, orderRef);
        Vm.Log[] memory logs = vm.getRecordedLogs();
        assertEq(logs[logs.length - 1].topics[2], bytes32(uint256(uint160(other))));
        assertEq(usdc.balanceOf(seller), 5e6);
    }

    function test_PaidTopicMatchesQPipeConstant() public pure {
        // QPipe.h stores this hash as QPIPE_PAID_TOPIC_0..3 (four big-endian 64-bit words)
        assertEq(PAID_SIG, bytes32(0x060bb954af967ecb7aa08a0072a7f8fe308ceee2f5d15f4a9d4a5275a5fe79e9));
        assertEq(QPipeRouter.Paid.selector, PAID_SIG);
    }

    function testFuzz_Pay(uint96 amount, bytes32 ref, address to) public {
        vm.assume(amount > 0 && amount <= 1_000_000e6);
        vm.assume(to != address(0) && to != payer && to != address(router));
        seller = to;
        uint256 before = usdc.balanceOf(to);
        vm.recordLogs();
        vm.prank(payer);
        router.pay(address(usdc), to, amount, ref);
        assertEq(usdc.balanceOf(to) - before, amount);
        assertEq(usdc.balanceOf(address(router)), 0);
        _assertAdjacentLogs(address(usdc), amount, ref);
    }
}
