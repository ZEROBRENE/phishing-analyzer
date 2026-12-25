"""PDF Report generation for phishing analysis findings."""
from fpdf import FPDF
from datetime import datetime


class PhishingReport(FPDF):
    def normalize_text(self, text):
        # Built-in PDF fonts are Latin-1 only; replace anything else instead of crashing
        text = str(text).encode("latin-1", errors="replace").decode("latin-1")
        return super().normalize_text(text)

    def multi_cell(self, *args, **kwargs):
        kwargs.setdefault("new_x", "LMARGIN")
        kwargs.setdefault("new_y", "NEXT")
        return super().multi_cell(*args, **kwargs)

    def header(self):
        self.set_font('Helvetica', 'B', 15)
        self.cell(0, 10, 'Phishing Email Analysis Report', 0, 1, 'C')
        self.set_font('Helvetica', '', 10)
        self.cell(0, 10, f'Generated on: {datetime.now().strftime("%Y-%m-%d %H:%M:%S")}', 0, 1, 'C')
        self.ln(10)

    def footer(self):
        self.set_y(-15)
        self.set_font('Helvetica', 'I', 8)
        self.cell(0, 10, f'Page {self.page_no()}/{{nb}}', 0, 0, 'C')


def generate_pdf_report(analysis_result: dict, output_path: str):
    """Generate a PDF report from analysis results."""
    pdf = PhishingReport()
    pdf.alias_nb_pages()
    pdf.add_page()

    # ── Summary Section ───────────────────────────────────────────
    pdf.set_font('Helvetica', 'B', 14)
    pdf.cell(0, 10, 'Summary', 0, 1, 'L')
    pdf.set_font('Helvetica', '', 12)

    score = analysis_result.get("score", 0)
    risk_level = analysis_result.get("risk_level", "Unknown")

    # Set color based on risk level
    if score >= 80:
        pdf.set_text_color(255, 0, 0)  # Red
    elif score >= 60:
        pdf.set_text_color(255, 165, 0)  # Orange
    elif score >= 25:
        pdf.set_text_color(200, 200, 0)  # Yellow
    else:
        pdf.set_text_color(0, 128, 0)  # Green

    pdf.cell(0, 10, f'Risk Score: {score}/100 ({risk_level})', 0, 1, 'L')
    pdf.set_text_color(0, 0, 0)  # Reset to black

    summary = analysis_result.get("summary", {})
    pdf.cell(0, 10, f'Critical Findings: {summary.get("critical", 0)}', 0, 1, 'L')
    pdf.cell(0, 10, f'High Findings: {summary.get("high", 0)}', 0, 1, 'L')
    pdf.cell(0, 10, f'Medium Findings: {summary.get("medium", 0)}', 0, 1, 'L')
    pdf.cell(0, 10, f'Low Findings: {summary.get("low", 0)}', 0, 1, 'L')
    pdf.ln(5)

    # ── Email Metadata ────────────────────────────────────────────
    pdf.set_font('Helvetica', 'B', 14)
    pdf.cell(0, 10, 'Email Information', 0, 1, 'L')
    pdf.set_font('Helvetica', '', 10)

    parsed = analysis_result.get("parsed", {})
    pdf.cell(0, 8, f'Subject: {parsed.get("subject", "N/A")}', 0, 1, 'L')
    pdf.cell(0, 8, f'From: {parsed.get("from", "N/A")}', 0, 1, 'L')
    pdf.cell(0, 8, f'To: {parsed.get("to", "N/A")}', 0, 1, 'L')
    pdf.cell(0, 8, f'Date: {parsed.get("date", "N/A")}', 0, 1, 'L')
    pdf.ln(5)

    # ── Indicator Breakdown ────────────────────────────────────────
    pdf.set_font('Helvetica', 'B', 14)
    pdf.cell(0, 10, 'Indicators Detected', 0, 1, 'L')

    hit_indicators = [ind for ind in analysis_result.get("indicators", []) if ind.get("hit")]

    if not hit_indicators:
        pdf.set_font('Helvetica', 'I', 10)
        pdf.cell(0, 10, 'No significant indicators detected.', 0, 1, 'L')
    else:
        for ind in hit_indicators:
            pdf.set_font('Helvetica', 'B', 11)
            # Color indicator by category
            cat = ind.get("category", "")
            if cat == "Critical": pdf.set_text_color(200, 0, 0)
            elif cat == "High": pdf.set_text_color(255, 69, 0)
            elif cat == "Medium": pdf.set_text_color(255, 140, 0)
            else: pdf.set_text_color(100, 100, 100)

            pdf.cell(0, 8, f'[{cat}] {ind.get("name")}', 0, 1, 'L')
            pdf.set_text_color(0, 0, 0)
            pdf.set_font('Helvetica', '', 10)
            pdf.multi_cell(0, 5, ind.get("evidence") or ind.get("description", ""), 0, 'L')
            pdf.ln(3)

    # ── Links ───────────────────────────────────────────────────
    links = parsed.get("links", [])
    if links:
        pdf.add_page()
        pdf.set_font('Helvetica', 'B', 14)
        pdf.cell(0, 10, 'Detected Links', 0, 1, 'L')
        pdf.set_font('Helvetica', '', 8)
        for link in links[:50]:  # Limit to 50 links
            pdf.multi_cell(0, 4, link, 0, 'L')
            pdf.ln(1)
        if len(links) > 50:
            pdf.cell(0, 10, f'... and {len(links)-50} more links.', 0, 1, 'L')

    pdf.output(output_path)
    return output_path
