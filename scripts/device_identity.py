"""Read and validate the selected USB recovery device."""
import subprocess
BOARDS={"n71ap":("iPhone8,1",0x8000,4)}

def identity(recovery, ecid=None):
    args = [recovery] + (["-i", hex(ecid)] if ecid else []) + ["-q"]
    result = subprocess.run(args, capture_output=True, text=True, timeout=10)
    if result.returncode:
        raise RuntimeError("No recovery/DFU device detected. Connect the N71AP and enter DFU (black screen).")
    fields = dict(line.split(":", 1) for line in result.stdout.splitlines() if ":" in line)
    fields = {k.strip(): v.strip() for k, v in fields.items()}
    board = fields.get("MODEL", "").lower()
    if board not in BOARDS:
        raise RuntimeError("Only the Samsung A9 N71AP iPhone 6s is supported.")
    product, chip, bid = BOARDS[board]
    actual = (fields.get("PRODUCT"), int(fields["CPID"], 16), int(fields["BDID"], 16))
    if actual != (product, chip, bid):
        raise RuntimeError("Board, chip and product identity do not match.")
    result_ecid = int(fields["ECID"], 16)
    if ecid is not None and result_ecid != ecid:
        raise RuntimeError("The connected device identity changed.")
    return {"board": board, "product": product, "chip": chip, "bdid": bid, "ecid": result_ecid, "mode": fields.get("MODE", ""), "pwned": "PWND" in result.stdout}
