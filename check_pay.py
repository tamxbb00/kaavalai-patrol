"""Checks payment flags with made-up data in a temporary folder."""
import os,sys,tempfile
sys.path.insert(0,os.path.dirname(os.path.abspath(__file__)))
os.chdir(tempfile.mkdtemp());os.mkdir("data")
import gaps,intel
from pathlib import Path
Path("beneficiaries.csv").write_text("demo.example,real@okaxis")
Path("gateway_blocklist.csv").write_text("bad-gateway.example")

def check(label,flag,**page):
    r=intel.assess("",{"domain":"demo.example","shot":"x"}|page)
    print("PASS" if flag in r["flags"] else "FAIL",label)

check("3  third-party account","Payment to unrelated third-party account",text="Pay to other@ybl")
check("8  blocked gateway","Unauthorised payment gateway",links=["https://bad-gateway.example/pay"])
check("9  gateway mismatch","Gateway and domain mismatch",text="We use razorpay",links=["https://other.example/checkout"])
check("14 business mismatch","Payment method does not fit the business",text="Income tax refund: pay by gift card")
check("16 no payment interface","Payment details in text or image",text="Pay to shop@ybl")
first={"text":"Pay to one@ybl"};gaps.enrich(first,"demo.example")
second={"text":"Pay to two@ybl"};gaps.enrich(second,"demo.example")
check("15 payment ID changed","Payment identifier changed",**second)