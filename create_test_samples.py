import os
import struct

import numpy as np
from PIL import Image

print("[*] Generating controlled AegisSOC test artifacts...\n")

# Vector B: clean, low-entropy reference image.
clean_data = np.zeros((300, 300, 3), dtype=np.uint8)
clean_data[:, :] = [45, 85, 125]
Image.fromarray(clean_data).save("clean_reference.png")
print("[+] clean_reference.png — expected low entropy")

# Vector B: deterministic LSB payload in a high-entropy carrier.
rng = np.random.default_rng(20261212)
noise = rng.integers(0, 256, (300, 300, 3), dtype=np.uint8)
payload = b"AEGISSOC_DEMO_LSB_PAYLOAD::STATIC_TEST_ONLY"
red = noise[:, :, 0].reshape(-1).astype(np.uint8)
for bit_index in range(len(payload) * 8):
    byte_value = payload[bit_index // 8]
    bit_value = (byte_value >> (7 - (bit_index % 8))) & 1
    red[bit_index] = (red[bit_index] & 0xFE) | bit_value
noise[:, :, 0] = red.reshape((300, 300))
Image.fromarray(noise).save("malicious_stego.png")
print("[+] malicious_stego.png — high-entropy carrier with known LSB marker")

# Vector C: minimal synthetic PDF files for the visible-token triage demonstration.
# These fixtures are test strings only; they are not intended to exploit a PDF reader.
clean_pdf = (
    b"%PDF-1.4\\n"
    b"1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\\n"
    b"2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj\\n"
    b"3 0 obj << /Type /Page /Parent 2 0 R >> endobj\\n"
    b"%%EOF\\n"
)
with open("clean_reference.pdf", "wb") as sample_file:
    sample_file.write(clean_pdf)
print("[+] clean_reference.pdf — no selected active-content tokens")

suspicious_pdf = (
    b"%PDF-1.4\\n"
    b"1 0 obj << /Type /Catalog /Pages 2 0 R /OpenAction << /S /JavaScript /JS (AEGIS_DEMO_MARKER) >> >> endobj\\n"
    b"2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj\\n"
    b"3 0 obj << /Type /Page /Parent 2 0 R >> endobj\\n"
    b"%%EOF\\n"
)
with open("suspicious_pdf_demo.pdf", "wb") as sample_file:
    sample_file.write(suspicious_pdf)
print("[+] suspicious_pdf_demo.pdf — synthetic /OpenAction + /JavaScript indicator")

# Vector A: inert PE-shaped test fixture. It is NOT executable malware.
# The fixture has a valid DOS header, PE signature, COFF header, and PE32
# Optional Header magic so the format router can validate its structure.
pe = bytearray(0x80)
pe[:16] = b"MZ\x90\x00\x03\x00\x00\x00\x04\x00\x00\x00\xff\xff\x00\x00"
pe[0x3C:0x40] = struct.pack("<I", 0x80)
pe.extend(b"PE\x00\x00")
pe.extend(struct.pack("<HHIIIHH", 0x014C, 3, 0, 0, 0, 0x00E0, 0x010F))

optional_header = bytearray(0xE0)
optional_header[0:2] = struct.pack("<H", 0x010B)  # PE32
optional_header[2] = 14  # Linker version
optional_header[16:20] = struct.pack("<I", 0x1000)  # AddressOfEntryPoint
optional_header[20:24] = struct.pack("<I", 0x1000)  # BaseOfCode
optional_header[24:28] = struct.pack("<I", 0x2000)  # BaseOfData
optional_header[28:32] = struct.pack("<I", 0x00400000)  # ImageBase
optional_header[32:36] = struct.pack("<I", 0x1000)  # SectionAlignment
optional_header[36:40] = struct.pack("<I", 0x0200)  # FileAlignment
pe.extend(optional_header)
pe.extend(b"UPX0\x00\x00\x00\x00")
pe.extend(rng.bytes(12_000))
pe.extend(b"UPX1\x00\x00\x00\x00")
pe.extend(rng.bytes(28_000))
with open("malicious_simulated.exe", "wb") as sample_file:
    sample_file.write(pe)
print("[+] malicious_simulated.exe — inert PE-shaped fixture (not malware)")

print("\n[✓] Demo test artifacts generated.")
