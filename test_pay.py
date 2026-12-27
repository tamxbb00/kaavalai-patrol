"""Payment red flags on a made-up page and QR code."""
import tempfile,unittest
from pathlib import Path
import cv2,gaps,intel

class Payment(unittest.TestCase):
    def test_qr_and_flags(self):
        img=cv2.QRCodeEncoder.create().encode("upi://pay?pa=9000000001@ybl&am=10")
        img=cv2.resize(img,None,fx=8,fy=8,interpolation=cv2.INTER_NEAREST)
        img=cv2.copyMakeBorder(img,40,40,40,40,cv2.BORDER_CONSTANT,value=255)
        path=Path(tempfile.mkdtemp())/"qr.png";cv2.imwrite(str(path),img)
        qr=gaps.read_qr(path)
        self.assertEqual(len(qr),1)
        page={"domain":"demo.example","shot":"x","qr":qr,"text":"Income tax refund. Scan the QR. A/C No: 123456789012 and account number 999999999999"}
        r=intel.assess("",page)
        for flag in ("QR with unidentified beneficiary","Multiple bank accounts","Payment method does not fit the business","Payment details in text or image"):
            self.assertIn(flag,r["flags"])
        for h in r["flag_details"]:h["officer"]="Rejected"
        again=intel.assess("",page|r)
        self.assertEqual((again["score"],again["payment_risk"]),(0,0))

if __name__=="__main__":unittest.main()