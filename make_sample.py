"""Creates sample_ncrp.xlsx with made-up data only."""
from openpyxl import Workbook

wb = Workbook()
ws = wb.active
ws.append(["NCRP sample export (made-up data)"])
ws.append(["Acknowledgement No", "Crime Additional Information", "Suspect Mobile No",
           "Suspect Social Media ID", "Suspect Bank Details"])
ws.append(["DEMO001", "Caller Ravi Demo sent hxxps://demo-loan[.]xyz/pay and asked me to pay to "
           "demofraud@okaxis. WhatsApp no 90000 00001. UTR: 412345678901",
           "9000000001", "Telegram id: @demo_loan_help", "A/C No: 123456789012 IFSC DEMO0001234"])
ws.append(["DEMO002", "Job offer on insta id @demo.jobs, group https://chat.whatsapp.com/DemoInvite123 "
           "and site www.demo-jobs.top. Paid to demofraud@okaxis", "", "facebook.com/demo.jobs.page", ""])
wb.save("sample_ncrp.xlsx")
print("Created sample_ncrp.xlsx")