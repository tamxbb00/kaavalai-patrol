"""(o) Draft notice as DOCX or PDF, with a screenshot annexure. One wording for both."""
import io,html
import evidence
from intel import notice_lines

TITLE="DRAFT - Notice under Section 79(3)(b), IT Act, 2000"

def annexure(data_dir,f):
    """Top part of the latest screenshot as PNG bytes, only if its hash still matches."""
    h=f.get("shot");p=data_dir/f"{h}.png"
    if not h or not p.exists() or evidence.sha(p.read_bytes())!=h:return None
    from PIL import Image
    img=Image.open(p);w,height=img.size;out=io.BytesIO()
    img.crop((0,0,w,min(height,int(w*1.2)))).save(out,"PNG");out.seek(0)
    return out

def docx(r,f,data_dir):
    from docx import Document
    from docx.shared import Inches
    d=Document();d.add_heading(TITLE,1)
    for line in notice_lines(r,f,evidence.records(data_dir,f)):d.add_paragraph(line)
    shot=annexure(data_dir,f)
    if shot:
        d.add_page_break();d.add_heading("Annexure: screenshot",2);d.add_picture(shot,width=Inches(6))
    out=io.BytesIO();d.save(out);return out.getvalue()

def pdf(r,f,data_dir):
    from reportlab.platypus import SimpleDocTemplate,Paragraph,PageBreak,Image
    from reportlab.lib.styles import getSampleStyleSheet
    s=getSampleStyleSheet();out=io.BytesIO()
    body=[Paragraph(TITLE,s["Title"])]+[Paragraph(html.escape(str(x)),s["BodyText"]) for x in notice_lines(r,f,evidence.records(data_dir,f))]
    shot=annexure(data_dir,f)
    if shot:
        from PIL import Image as Picture
        w,h=Picture.open(shot).size;shot.seek(0);scale=min(450/w,620/h)
        body+=[PageBreak(),Paragraph("Annexure: screenshot",s["Heading2"]),Image(shot,width=w*scale,height=h*scale)]
    SimpleDocTemplate(out).build(body);return out.getvalue()
