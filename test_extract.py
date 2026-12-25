from extract import fields, find, grounded

row = {"complaint_id": "C1", "complainant_mobile": "9000000001",
       "crime_additional_information": "WhatsApp number 9876543210. insta id: deal_king. "
       "https://facebook.com/quickloan.offers mail help@fake-shop.co.in pay a/c no 123456789012 upi abc@ybl",
       "suspect_telegram": "@fastprofit", "suspect_instagram": "shop.zone"}
got = set(find(fields(row), use_ai=False)[0])
for want in [("whatsapp", "9876543210"), ("instagram", "deal_king"), ("facebook", "facebook.com/quickloan.offers"),
             ("email", "help@fake-shop.co.in"), ("bank account", "123456789012"), ("upi", "abc@ybl"),
             ("telegram", "fastprofit"), ("instagram", "shop.zone")]:
    assert want in got or (want[0], "https://" + want[1]) in got, (want, got)
assert not any("9000000001" in v for _, v in got), "victim number leaked"
text = "Telegram group fastprofitclub la join panna sonnanga"
assert grounded({"type": "telegram", "value": "fastprofitclub"}, text)
assert not grounded({"type": "telegram", "value": "madeupname"}, text), "invented value accepted"
assert not grounded({"type": "telegram", "value": "Telegram"}, text)
print("ALL PASS")