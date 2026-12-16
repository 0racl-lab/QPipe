#!/usr/bin/env python3
"""Mutation check for QPipeRouter.sol: each mutation must make `forge test` fail.
Usage: python3 test/mutations.py   (env FORGE_TEST overrides the test command)"""
import subprocess
import os
HERE=os.path.dirname(os.path.abspath(__file__))
ROOT=os.path.dirname(HERE)
p=os.path.join(ROOT,'src','QPipeRouter.sol')
orig=open(p).read()
M=[("if (seller == address(0)) revert ZeroSeller();",""),
   ("if (amount == 0) revert ZeroAmount();",""),
   ("if (token.code.length == 0) revert NotAContract();",""),
   ("if (!ok || (ret.length != 0","if ((ret.length != 0"),
   ("(ret.length != 0 && (ret.length != 32 ||","(ret.length != 0 && ("),
   ("abi.decode(ret, (uint256)) != 1","abi.decode(ret, (uint256)) == 0"),
   ("abi.encodeWithSelector(0x23b872dd, msg.sender, seller, amount)","abi.encodeWithSelector(0x23b872dd, msg.sender, seller, amount - 1)"),
   ("emit Paid(orderRef, msg.sender, token, seller, amount);","emit Paid(orderRef, tx.origin, token, seller, amount);"),
   ("emit Paid(orderRef, msg.sender, token, seller, amount);","emit Paid(bytes32(0), msg.sender, token, seller, amount);"),
   ("emit Paid(orderRef, msg.sender, token, seller, amount);",""),
   ("event Paid(bytes32 indexed orderRef, address indexed payer, address indexed token, address seller, uint256 amount);","event Paid(bytes32 indexed orderRef, address indexed payer, address token, address seller, uint256 amount);"),
   ("function pay(address token, address seller, uint256 amount, bytes32 orderRef) external {","function pay(address token, address seller, uint256 amount, bytes32 orderRef) external payable {"),
]
bad=0
try:
    for a,b in M:
        assert a in orig, a
        open(p,'w').write(orig.replace(a,b,1))
        r=subprocess.run(os.environ.get("FORGE_TEST","forge test"),shell=True,cwd=ROOT,capture_output=True,text=True)
        caught = r.returncode!=0
        if not caught: bad+=1
        print(("caught  " if caught else "SURVIVED"), a[:60], "->", b[:40])
finally:
    open(p,'w').write(orig)
print(len(M)-bad,"/",len(M),"mutations caught")
raise SystemExit(1 if bad else 0)
