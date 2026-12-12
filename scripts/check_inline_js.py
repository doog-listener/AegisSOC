from html.parser import HTMLParser
from pathlib import Path


class InlineScriptParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.in_inline_script = False
        self.current = []
        self.scripts = []

    def handle_starttag(self, tag, attrs):
        if tag.lower() == 'script':
            self.in_inline_script = not any(key.lower() == 'src' for key, _ in attrs)
            self.current = []

    def handle_data(self, data):
        if self.in_inline_script:
            self.current.append(data)

    def handle_endtag(self, tag):
        if tag.lower() == 'script' and self.in_inline_script:
            self.scripts.append(''.join(self.current))
            self.in_inline_script = False
            self.current = []


html = Path('index.html').read_text(encoding='utf-8')
parser = InlineScriptParser()
parser.feed(html)
if not parser.scripts:
    raise SystemExit('No inline JavaScript found in index.html')
for index, source in enumerate(parser.scripts):
    Path(f'/tmp/aegissoc-inline-{index}.js').write_text(source, encoding='utf-8')
print(f'Extracted {len(parser.scripts)} inline script(s) for Node syntax checks.')