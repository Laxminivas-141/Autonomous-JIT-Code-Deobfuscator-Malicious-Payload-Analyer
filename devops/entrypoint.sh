#!/usr/bin/env bash
# ═══════════════════════════════════════════════════════════════════════════════
# JIT Payload Analyzer — Sandbox Entrypoint
# ═══════════════════════════════════════════════════════════════════════════════
# Orchestrates the full pipeline: JIT extraction → AI classification → report
# ═══════════════════════════════════════════════════════════════════════════════

set -euo pipefail

echo "══════════════════════════════════════════════════════════════"
echo "  🔬 JIT Payload Analyzer — Sandbox Environment"
echo "══════════════════════════════════════════════════════════════"
echo "[INIT] Starting analysis pipeline..."
echo "[INIT] Payload directory: ${PAYLOAD_DIR}"
echo "[INIT] Dump directory:    ${DUMP_DIR}"
echo "[INIT] Report directory:  ${REPORT_DIR}"

# ─── Validate environment ────────────────────────────────────────────────────
python -c "
import frida
import unicorn
import torch
print(f'[CHECK] Frida version:   {frida.__version__}')
print(f'[CHECK] Unicorn ready:   OK')
print(f'[CHECK] PyTorch version: {torch.__version__}')
print(f'[CHECK] CUDA available:  {torch.cuda.is_available()}')
print('[CHECK] ✅ All dependencies verified')
"

# ─── Process each payload in the staging directory ────────────────────────────
PAYLOAD_COUNT=$(find "${PAYLOAD_DIR}" -type f | wc -l)
echo "[SCAN] Found ${PAYLOAD_COUNT} payload(s) to analyze"

for payload_file in "${PAYLOAD_DIR}"/*; do
    [ -f "$payload_file" ] || continue
    
    BASENAME=$(basename "$payload_file")
    echo ""
    echo "──────────────────────────────────────────────────────────────"
    echo "[ANALYZE] Processing: ${BASENAME}"
    echo "──────────────────────────────────────────────────────────────"
    
    # Stage 1: JIT Extraction (Frida + Unicorn)
    echo "[STAGE 1] Running JIT extractor..."
    python /app/jit_extractor.py \
        --target "$payload_file" \
        --output "${DUMP_DIR}/${BASENAME}.dump" \
        --log-level "${LOG_LEVEL}" \
        2>&1 | tee "${REPORT_DIR}/${BASENAME}.extract.log"
    
    # Stage 2: AI Classification (PyTorch + Pinecone)
    echo "[STAGE 2] Running AI classifier..."
    python /app/classifier.py \
        --input "${DUMP_DIR}/${BASENAME}.dump" \
        --output "${REPORT_DIR}/${BASENAME}.report.json" \
        --model-dir "${MODEL_DIR}" \
        2>&1 | tee "${REPORT_DIR}/${BASENAME}.classify.log"
    
    echo "[DONE] ✅ Analysis complete for ${BASENAME}"
done

echo ""
echo "══════════════════════════════════════════════════════════════"
echo "  ✅ All payloads processed. Reports in ${REPORT_DIR}"
echo "══════════════════════════════════════════════════════════════"
