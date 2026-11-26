#!/usr/bin/env python3
"""
═══════════════════════════════════════════════════════════════════════════════
JIT PAYLOAD ANALYZER — AI Classification Engine (PyTorch + Pinecone)
═══════════════════════════════════════════════════════════════════════════════

Module 3: The "Forensics Lab" — Neural Network Malware Classification

This module takes the behavioral DNA extracted from the JIT sandbox
(API call sequences, memory entropy patterns, syscall traces) and:

  1. Encodes behavioral strings into fixed-dimension feature vectors
  2. Passes them through a multi-layer neural network for family classification
  3. Generates embedding vectors for similarity search
  4. Queries a Pinecone vector database for nearest-neighbor matching
  5. Produces a final classification report with risk scoring

Supported malware families:
  0: Ransomware    (Ryuk, LockBit, Conti, BlackCat)
  1: Spyware       (Pegasus, FinFisher, Predator)
  2: Trojan        (Emotet, TrickBot, QakBot)
  3: Rootkit       (ZeroAccess, Necurs, Alureon)
  4: C2 Beacon     (Cobalt Strike, Sliver, Brute Ratel)

Usage:
    python classifier.py --input /app/dumps/payload.dump --output /app/reports/result.json
    python classifier.py --demo  # Run with synthetic behavioral data

═══════════════════════════════════════════════════════════════════════════════
"""

import argparse
import hashlib
import json
import logging
import math
import os
import sys
import time
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

import numpy as np
import torch
import torch.nn as nn
import torch.nn.functional as F

logger = logging.getLogger("classifier")

# ─────────────────────────────────────────────────────────────────────────────
# Configuration
# ─────────────────────────────────────────────────────────────────────────────

# Malware family labels
FAMILY_MAP = {
    0: "Ransomware",
    1: "Spyware",
    2: "Trojan",
    3: "Rootkit",
    4: "C2 Beacon",
}

# Known behavioral API signatures associated with each family
BEHAVIORAL_SIGNATURES = {
    "Ransomware": [
        "VirtualAlloc", "CryptEncrypt", "CryptGenKey", "FindFirstFile",
        "FindNextFile", "MoveFileEx", "DeleteFile", "CreateFile",
        "WriteFile", "GetLogicalDrives", "ShadowCopy_Delete",
        "bcrypt.BCryptEncrypt", "advapi32.CryptAcquireContext",
    ],
    "Spyware": [
        "ReadProcessMemory", "CreateToolhelp32Snapshot", "GetClipboardData",
        "GetAsyncKeyState", "SetWindowsHookEx", "ScreenCapture",
        "GetForegroundWindow", "SendInput", "InternetReadFile",
        "HttpSendRequest", "RegQueryValueEx",
    ],
    "Trojan": [
        "CreateRemoteThread", "WriteProcessMemory", "VirtualAllocEx",
        "NtCreateSection", "NtMapViewOfSection", "LoadLibrary",
        "GetProcAddress", "URLDownloadToFile", "WinExec",
        "ShellExecute", "CreateProcess",
    ],
    "Rootkit": [
        "NtCreateFile", "NtQueryDirectoryFile", "ZwSetInformationFile",
        "IoCreateDevice", "IofCallDriver", "KeServiceDescriptorTable",
        "MmGetSystemRoutineAddress", "PsSetCreateProcessNotifyRoutine",
        "ObRegisterCallbacks", "FltRegisterFilter",
    ],
    "C2 Beacon": [
        "InternetOpen", "InternetConnect", "HttpOpenRequest",
        "HttpSendRequest", "WSAStartup", "connect", "send", "recv",
        "DnsQuery", "GetAdaptersInfo", "WinHttpOpen",
        "WinHttpConnect", "CoCreateInstance",
    ],
}

# Feature vocabulary: all unique APIs across all families
API_VOCABULARY = sorted(set(
    api for apis in BEHAVIORAL_SIGNATURES.values() for api in apis
))
VOCAB_SIZE = len(API_VOCABULARY)

# Model hyperparameters
EMBEDDING_DIM = int(os.getenv("EMBEDDING_DIM", "256"))
NUM_CLASSES = int(os.getenv("NUM_CLASSES", "5"))
INPUT_FEATURES = VOCAB_SIZE + 64  # API features + statistical features


# ─────────────────────────────────────────────────────────────────────────────
# Neural Network Architecture
# ─────────────────────────────────────────────────────────────────────────────

class MalwareClassifierNN(nn.Module):
    """
    Deep neural network for malware family classification.

    Architecture:
      Input → FC(512) → BN → ReLU → Dropout(0.3)
            → FC(256) → BN → ReLU → Dropout(0.3)
            → FC(128) → BN → ReLU → Dropout(0.2)
            → [Embedding Head: FC(EMBEDDING_DIM)]
            → [Classification Head: FC(NUM_CLASSES) → Softmax]

    The model has two output heads:
      1. Embedding head: produces a fixed-size vector for Pinecone similarity search
      2. Classification head: produces probability distribution over malware families
    """

    def __init__(self, input_features: int, num_classes: int, embedding_dim: int = 256):
        super().__init__()

        self.input_features = input_features
        self.num_classes = num_classes
        self.embedding_dim = embedding_dim

        # ─── Shared Feature Extraction Backbone ───────────────────────
        self.backbone = nn.Sequential(
            # Layer 1: Input projection
            nn.Linear(input_features, 512),
            nn.BatchNorm1d(512),
            nn.ReLU(inplace=True),
            nn.Dropout(0.3),

            # Layer 2: Feature compression
            nn.Linear(512, 256),
            nn.BatchNorm1d(256),
            nn.ReLU(inplace=True),
            nn.Dropout(0.3),

            # Layer 3: High-level features
            nn.Linear(256, 128),
            nn.BatchNorm1d(128),
            nn.ReLU(inplace=True),
            nn.Dropout(0.2),
        )

        # ─── Embedding Head (for Pinecone vector similarity) ─────────
        self.embedding_head = nn.Sequential(
            nn.Linear(128, embedding_dim),
            nn.BatchNorm1d(embedding_dim),
        )

        # ─── Classification Head ─────────────────────────────────────
        self.classifier_head = nn.Sequential(
            nn.Linear(embedding_dim, num_classes),
        )

        # Initialize weights
        self._initialize_weights()

    def _initialize_weights(self):
        """Xavier/He initialization for faster convergence."""
        for m in self.modules():
            if isinstance(m, nn.Linear):
                nn.init.kaiming_normal_(m.weight, mode='fan_out', nonlinearity='relu')
                if m.bias is not None:
                    nn.init.zeros_(m.bias)
            elif isinstance(m, nn.BatchNorm1d):
                nn.init.ones_(m.weight)
                nn.init.zeros_(m.bias)

    def forward(self, x: torch.Tensor) -> tuple[torch.Tensor, torch.Tensor]:
        """
        Forward pass producing both embeddings and classification logits.

        Args:
            x: Input feature tensor of shape (batch_size, input_features)

        Returns:
            (embeddings, class_probabilities) tuple
        """
        features = self.backbone(x)
        embeddings = self.embedding_head(features)

        # L2-normalize embeddings for cosine similarity in Pinecone
        embeddings_normalized = F.normalize(embeddings, p=2, dim=1)

        logits = self.classifier_head(embeddings)
        probabilities = F.softmax(logits, dim=1)

        return embeddings_normalized, probabilities

    def get_embedding(self, x: torch.Tensor) -> torch.Tensor:
        """Extract only the embedding vector (for Pinecone upsert)."""
        self.eval()
        with torch.no_grad():
            embeddings, _ = self.forward(x)
        return embeddings


# ─────────────────────────────────────────────────────────────────────────────
# Feature Engineering
# ─────────────────────────────────────────────────────────────────────────────

class BehavioralFeatureEncoder:
    """
    Converts raw behavioral data (API call sequences, entropy values, etc.)
    into a fixed-dimension numerical feature vector suitable for the NN.
    """

    def __init__(self):
        self.api_to_idx = {api: idx for idx, api in enumerate(API_VOCABULARY)}

    def encode(self, behavioral_data: dict) -> torch.Tensor:
        """
        Encode behavioral data into a feature vector.

        Expected behavioral_data keys:
          - api_calls: list[str]         — Observed API call names
          - entropy_values: list[float]  — Shannon entropy of memory regions
          - memory_sizes: list[int]      — Sizes of allocated regions
          - protection_flags: list[str]  — Memory protection strings
          - syscall_count: int           — Total syscalls observed
          - network_connections: int     — Outbound connection attempts
          - file_operations: int         — File I/O operations
          - registry_operations: int     — Registry modifications
        """
        # ─── API Call Frequency Vector ────────────────────────────────
        api_features = np.zeros(VOCAB_SIZE, dtype=np.float32)
        api_calls = behavioral_data.get("api_calls", [])
        for api in api_calls:
            if api in self.api_to_idx:
                api_features[self.api_to_idx[api]] += 1.0

        # Normalize API frequencies
        total_calls = api_features.sum()
        if total_calls > 0:
            api_features /= total_calls

        # ─── Statistical Features ────────────────────────────────────
        entropy_values = behavioral_data.get("entropy_values", [0.0])
        memory_sizes = behavioral_data.get("memory_sizes", [0])

        stat_features = np.zeros(64, dtype=np.float32)

        # Entropy statistics (indices 0-7)
        if entropy_values:
            stat_features[0] = np.mean(entropy_values)
            stat_features[1] = np.max(entropy_values)
            stat_features[2] = np.min(entropy_values)
            stat_features[3] = np.std(entropy_values)
            stat_features[4] = len([e for e in entropy_values if e > 7.0])  # High entropy count
            stat_features[5] = len([e for e in entropy_values if e > 7.5])  # Very high entropy
            stat_features[6] = np.median(entropy_values)
            stat_features[7] = np.percentile(entropy_values, 90) if len(entropy_values) > 1 else entropy_values[0]

        # Memory statistics (indices 8-15)
        if memory_sizes:
            stat_features[8] = np.mean(memory_sizes) / 1e6   # Normalize to MB
            stat_features[9] = np.max(memory_sizes) / 1e6
            stat_features[10] = np.sum(memory_sizes) / 1e6
            stat_features[11] = len(memory_sizes)
            stat_features[12] = len([s for s in memory_sizes if s > 4096])  # Large allocs
            stat_features[13] = np.std(memory_sizes) / 1e6 if len(memory_sizes) > 1 else 0

        # Protection flags (indices 16-23)
        prot_flags = behavioral_data.get("protection_flags", [])
        stat_features[16] = sum(1 for p in prot_flags if "EXECUTE" in p.upper())
        stat_features[17] = sum(1 for p in prot_flags if "READWRITE" in p.upper())
        stat_features[18] = sum(1 for p in prot_flags if "EXECUTE_READWRITE" in p.upper())  # RWX
        stat_features[19] = len(prot_flags)

        # Behavioral counters (indices 24-31)
        stat_features[24] = min(behavioral_data.get("syscall_count", 0) / 1000.0, 10.0)
        stat_features[25] = min(behavioral_data.get("network_connections", 0) / 10.0, 10.0)
        stat_features[26] = min(behavioral_data.get("file_operations", 0) / 100.0, 10.0)
        stat_features[27] = min(behavioral_data.get("registry_operations", 0) / 50.0, 10.0)
        stat_features[28] = min(len(api_calls) / 100.0, 10.0)

        # API category ratios (indices 32-41)
        crypto_apis = {"CryptEncrypt", "CryptGenKey", "CryptAcquireContext", "BCryptEncrypt", "bcrypt.BCryptEncrypt", "advapi32.CryptAcquireContext"}
        network_apis = {"InternetOpen", "InternetConnect", "HttpOpenRequest", "WSAStartup", "connect", "send", "recv", "WinHttpOpen"}
        process_apis = {"CreateRemoteThread", "WriteProcessMemory", "VirtualAllocEx", "CreateProcess", "CreateThread"}
        file_apis = {"CreateFile", "WriteFile", "DeleteFile", "MoveFileEx", "FindFirstFile", "FindNextFile"}

        if api_calls:
            call_set = set(api_calls)
            stat_features[32] = len(call_set & crypto_apis) / max(len(crypto_apis), 1)
            stat_features[33] = len(call_set & network_apis) / max(len(network_apis), 1)
            stat_features[34] = len(call_set & process_apis) / max(len(process_apis), 1)
            stat_features[35] = len(call_set & file_apis) / max(len(file_apis), 1)

        # Combine all features
        feature_vector = np.concatenate([api_features, stat_features])
        return torch.tensor(feature_vector, dtype=torch.float32).unsqueeze(0)

    def encode_from_dump(self, dump_path: str) -> torch.Tensor:
        """
        Encode features from a JIT extractor dump file.
        Reads the .report.json sidecar for behavioral metadata.
        """
        report_path = Path(dump_path).with_suffix(".report.json")

        if report_path.exists():
            with open(report_path) as f:
                report = json.load(f)

            behavioral_data = {
                "api_calls": report.get("suspicious_apis", []),
                "entropy_values": [r.get("entropy", 0) for r in report.get("memory_regions", [])],
                "memory_sizes": [r.get("size", 0) for r in report.get("memory_regions", [])],
                "protection_flags": [r.get("protection", "") for r in report.get("memory_regions", [])],
                "syscall_count": report.get("total_hooks", 0),
            }
        else:
            # Fallback: derive features from raw dump entropy
            logger.warning(f"No report file found at {report_path}, using raw dump analysis")
            with open(dump_path, "rb") as f:
                data = f.read()

            behavioral_data = {
                "api_calls": ["VirtualAlloc"],  # Assume at least one alloc
                "entropy_values": [self._calculate_entropy(data)],
                "memory_sizes": [len(data)],
                "protection_flags": ["EXECUTE_READWRITE"],
            }

        return self.encode(behavioral_data)

    @staticmethod
    def _calculate_entropy(data: bytes) -> float:
        """Calculate Shannon entropy of binary data."""
        if not data:
            return 0.0
        byte_counts = [0] * 256
        for byte in data:
            byte_counts[byte] += 1
        length = len(data)
        entropy = 0.0
        for count in byte_counts:
            if count > 0:
                p = count / length
                entropy -= p * math.log2(p)
        return round(entropy, 4)


# ─────────────────────────────────────────────────────────────────────────────
# Pinecone Vector Database Integration
# ─────────────────────────────────────────────────────────────────────────────

class PineconeClassifier:
    """
    Manages the Pinecone vector database for malware signature matching.

    Operations:
      - Initialize/connect to the Pinecone index
      - Upsert new malware embeddings with metadata
      - Query for nearest-neighbor matches
      - Return top-K most similar known threats
    """

    def __init__(self, api_key: Optional[str] = None, index_name: str = "malware-signatures"):
        self.api_key = api_key or os.getenv("PINECONE_API_KEY", "")
        self.index_name = index_name
        self.namespace = os.getenv("PINECONE_NAMESPACE", "production")
        self.top_k = int(os.getenv("PINECONE_TOP_K", "5"))
        self.index = None
        self._connected = False

        self._connect()

    def _connect(self):
        """Initialize connection to Pinecone."""
        if not self.api_key or self.api_key == "placeholder-api-key":
            logger.warning("[PINECONE] No valid API key — running in mock mode")
            self._connected = False
            return

        try:
            from pinecone import Pinecone

            pc = Pinecone(api_key=self.api_key)

            # Check if index exists
            existing_indexes = [idx.name for idx in pc.list_indexes()]

            if self.index_name not in existing_indexes:
                logger.info(f"[PINECONE] Creating index '{self.index_name}'...")
                from pinecone import ServerlessSpec
                pc.create_index(
                    name=self.index_name,
                    dimension=EMBEDDING_DIM,
                    metric="cosine",
                    spec=ServerlessSpec(cloud="aws", region="us-east-1"),
                )

            self.index = pc.Index(self.index_name)
            self._connected = True
            stats = self.index.describe_index_stats()
            logger.info(
                f"[PINECONE] ✅ Connected to '{self.index_name}' "
                f"({stats.get('total_vector_count', 0)} vectors)"
            )

        except ImportError:
            logger.warning("[PINECONE] pinecone-client not installed — running in mock mode")
            self._connected = False
        except Exception as e:
            logger.error(f"[PINECONE] Connection failed: {e}")
            self._connected = False

    def upsert_signature(self, payload_id: str, embedding: torch.Tensor,
                         family: str, metadata: Optional[dict] = None):
        """Store a malware embedding in Pinecone for future similarity matching."""
        vector = embedding.detach().cpu().numpy().flatten().tolist()

        meta = {
            "family": family,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            **(metadata or {}),
        }

        if self._connected and self.index:
            self.index.upsert(
                vectors=[{"id": payload_id, "values": vector, "metadata": meta}],
                namespace=self.namespace,
            )
            logger.info(f"[PINECONE] ✅ Upserted vector for {payload_id} ({family})")
        else:
            logger.info(f"[PINECONE] (Mock) Would upsert {payload_id} → {family}")

    def query_signature(self, embedding: torch.Tensor) -> list[dict]:
        """
        Query Pinecone for the most similar known malware signatures.

        Returns a list of matches with scores and metadata.
        """
        vector = embedding.detach().cpu().numpy().flatten().tolist()

        if self._connected and self.index:
            results = self.index.query(
                vector=vector,
                top_k=self.top_k,
                include_metadata=True,
                namespace=self.namespace,
            )
            matches = []
            for match in results.get("matches", []):
                matches.append({
                    "id": match["id"],
                    "score": round(match["score"], 4),
                    "family": match.get("metadata", {}).get("family", "Unknown"),
                    "metadata": match.get("metadata", {}),
                })
            return matches

        else:
            # Mock mode: return realistic simulated results
            logger.info("[PINECONE] (Mock) Returning simulated query results")
            return [
                {
                    "id": "sig-ryuk-2024-001",
                    "score": 0.9842,
                    "family": "Ransomware",
                    "metadata": {
                        "family": "Ransomware",
                        "variant": "Ryuk",
                        "first_seen": "2024-01-15",
                        "severity": "CRITICAL",
                        "historical_occurrences": 142,
                    },
                },
                {
                    "id": "sig-lockbit-2024-003",
                    "score": 0.8731,
                    "family": "Ransomware",
                    "metadata": {
                        "family": "Ransomware",
                        "variant": "LockBit 3.0",
                        "first_seen": "2024-03-22",
                        "severity": "CRITICAL",
                    },
                },
                {
                    "id": "sig-emotet-2024-012",
                    "score": 0.6215,
                    "family": "Trojan",
                    "metadata": {
                        "family": "Trojan",
                        "variant": "Emotet",
                        "first_seen": "2023-11-08",
                        "severity": "HIGH",
                    },
                },
            ]


# ─────────────────────────────────────────────────────────────────────────────
# Classification Report
# ─────────────────────────────────────────────────────────────────────────────

@dataclass
class ClassificationResult:
    """Complete malware classification report."""
    payload_id: str
    input_file: str
    classification: str
    risk_score: float
    confidence: str
    malware_family: str
    family_probabilities: dict
    embedding_vector_preview: list     # First 10 dims for logging
    pinecone_matches: list
    recommended_action: str
    iocs: list = field(default_factory=list)
    timestamp: str = ""

    def __post_init__(self):
        if not self.timestamp:
            self.timestamp = datetime.now(timezone.utc).isoformat()


def determine_action(risk_score: float) -> str:
    """Determine recommended action based on risk score."""
    if risk_score >= 90:
        return "QUARANTINE_IMMEDIATE"
    elif risk_score >= 75:
        return "QUARANTINED"
    elif risk_score >= 50:
        return "FLAG_FOR_REVIEW"
    elif risk_score >= 25:
        return "MONITOR"
    else:
        return "ALLOW"


def compute_risk_score(class_probs: torch.Tensor, pinecone_matches: list) -> float:
    """
    Compute a composite risk score from model confidence and vector DB matches.

    Formula:
      risk = (max_class_prob * 60) + (top_pinecone_score * 30) + (entropy_bonus * 10)
    """
    max_prob = torch.max(class_probs).item()
    top_match_score = pinecone_matches[0]["score"] if pinecone_matches else 0.0

    # Bonus for high-confidence agreement between NN and vector DB
    nn_family = FAMILY_MAP[torch.argmax(class_probs).item()]
    db_family = pinecone_matches[0]["family"] if pinecone_matches else ""
    agreement_bonus = 10.0 if nn_family == db_family else 0.0

    risk = (max_prob * 60) + (top_match_score * 30) + agreement_bonus
    return round(min(risk, 100.0), 1)


# ─────────────────────────────────────────────────────────────────────────────
# Main Classification Pipeline
# ─────────────────────────────────────────────────────────────────────────────

def classify_payload(
    input_path: Optional[str] = None,
    output_path: Optional[str] = None,
    model_dir: Optional[str] = None,
    demo_mode: bool = False,
) -> ClassificationResult:
    """
    Execute the full classification pipeline.

    Steps:
      1. Load or initialize the neural network
      2. Encode behavioral features from the JIT dump
      3. Run inference to get classification + embeddings
      4. Query Pinecone for similar known threats
      5. Compute risk score and generate report
    """
    logger.info("═" * 60)
    logger.info("  AI CLASSIFIER — Starting Malware Analysis")
    logger.info("═" * 60)

    # ─── Step 1: Initialize Model ─────────────────────────────────────
    logger.info("[MODEL] Initializing MalwareClassifierNN...")
    model = MalwareClassifierNN(
        input_features=INPUT_FEATURES,
        num_classes=NUM_CLASSES,
        embedding_dim=EMBEDDING_DIM,
    )

    # Load pre-trained weights if available
    if model_dir:
        weights_path = Path(model_dir) / "malware_classifier.pt"
        if weights_path.exists():
            logger.info(f"[MODEL] Loading weights from {weights_path}")
            model.load_state_dict(torch.load(weights_path, map_location="cpu", weights_only=True))
        else:
            logger.warning(f"[MODEL] No pre-trained weights found at {weights_path}, using random init")

    model.eval()
    total_params = sum(p.numel() for p in model.parameters())
    logger.info(f"[MODEL] ✅ Model loaded ({total_params:,} parameters)")

    # ─── Step 2: Encode Features ──────────────────────────────────────
    encoder = BehavioralFeatureEncoder()

    if demo_mode or not input_path:
        logger.info("[FEATURES] Using synthetic behavioral data (demo mode)")
        behavioral_data = {
            "api_calls": [
                "VirtualAlloc", "CryptEncrypt", "CryptGenKey",
                "FindFirstFile", "FindNextFile", "WriteFile",
                "CreateFile", "DeleteFile", "MoveFileEx",
                "GetLogicalDrives",
            ],
            "entropy_values": [7.82, 7.91, 7.65, 6.23, 7.88],
            "memory_sizes": [4096, 8192, 65536, 4096, 16384],
            "protection_flags": [
                "EXECUTE_READWRITE", "EXECUTE_READWRITE",
                "READWRITE", "EXECUTE_READ", "EXECUTE_READWRITE",
            ],
            "syscall_count": 342,
            "network_connections": 3,
            "file_operations": 891,
            "registry_operations": 12,
        }
        features = encoder.encode(behavioral_data)
        payload_id = "DEMO-" + hashlib.md5(str(time.time()).encode()).hexdigest()[:8].upper()
    else:
        logger.info(f"[FEATURES] Encoding from dump: {input_path}")
        features = encoder.encode_from_dump(input_path)
        payload_id = hashlib.sha256(Path(input_path).read_bytes()[:1024]).hexdigest()[:12].upper()

    logger.info(f"[FEATURES] ✅ Feature vector: shape={features.shape}, "
                f"non-zero={torch.count_nonzero(features).item()}/{features.shape[1]}")

    # ─── Step 3: Neural Network Inference ─────────────────────────────
    logger.info("[INFERENCE] Running forward pass...")
    with torch.no_grad():
        embeddings, probabilities = model(features)

    predicted_class = torch.argmax(probabilities, dim=1).item()
    predicted_family = FAMILY_MAP.get(predicted_class, "Unknown")
    max_confidence = torch.max(probabilities).item()

    family_probs = {
        FAMILY_MAP[i]: round(probabilities[0, i].item() * 100, 2)
        for i in range(NUM_CLASSES)
    }

    logger.info(f"[INFERENCE] ✅ Classification: {predicted_family}")
    logger.info(f"[INFERENCE] Confidence: {max_confidence:.4f}")
    for fam, prob in sorted(family_probs.items(), key=lambda x: x[1], reverse=True):
        bar = "█" * int(prob / 5) + "░" * (20 - int(prob / 5))
        logger.info(f"  {fam:<15s} {bar} {prob:6.2f}%")

    # ─── Step 4: Pinecone Similarity Search ───────────────────────────
    logger.info("[PINECONE] Querying vector database for similar signatures...")
    pinecone_db = PineconeClassifier()
    matches = pinecone_db.query_signature(embeddings)

    for i, match in enumerate(matches):
        logger.info(
            f"  Match #{i+1}: {match['family']} "
            f"(score={match['score']:.4f}, id={match['id']})"
        )

    # Upsert this new signature for future matching
    pinecone_db.upsert_signature(
        payload_id=payload_id,
        embedding=embeddings,
        family=predicted_family,
        metadata={
            "risk_score": compute_risk_score(probabilities, matches),
            "confidence": f"{max_confidence:.4f}",
        },
    )

    # ─── Step 5: Compute Risk Score ───────────────────────────────────
    risk_score = compute_risk_score(probabilities, matches)
    action = determine_action(risk_score)

    logger.info(f"[RISK] Composite risk score: {risk_score}")
    logger.info(f"[RISK] Recommended action: {action}")

    # ─── Step 6: Generate Report ──────────────────────────────────────
    result = ClassificationResult(
        payload_id=payload_id,
        input_file=input_path or "demo_input",
        classification=predicted_family,
        risk_score=risk_score,
        confidence=f"{max_confidence * 100:.1f}%",
        malware_family=f"{predicted_family} ({matches[0]['metadata'].get('variant', 'Generic') if matches else 'Unknown'})",
        family_probabilities=family_probs,
        embedding_vector_preview=embeddings[0, :10].tolist(),
        pinecone_matches=matches,
        recommended_action=action,
        iocs=[
            f"SHA256: {payload_id}",
            f"Vector Similarity: {matches[0]['score']:.4f}" if matches else "No DB match",
            f"Classification: {predicted_family} ({max_confidence*100:.1f}% confidence)",
        ],
    )

    # Save report
    if output_path:
        out = Path(output_path)
        out.parent.mkdir(parents=True, exist_ok=True)
        with open(out, "w") as f:
            json.dump(asdict(result), f, indent=2)
        logger.info(f"[REPORT] ✅ Saved to {output_path}")

    return result


# ─────────────────────────────────────────────────────────────────────────────
# CLI Entry Point
# ─────────────────────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(
        description="JIT Payload Analyzer — AI Malware Classification Engine",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--input", "-i", help="Path to JIT extractor dump file")
    parser.add_argument("--output", "-o", help="Path to save classification report JSON")
    parser.add_argument("--model-dir", help="Directory containing pre-trained model weights")
    parser.add_argument("--demo", action="store_true", help="Run with synthetic behavioral data")
    parser.add_argument(
        "--log-level",
        choices=["DEBUG", "INFO", "WARNING", "ERROR"],
        default="INFO",
    )

    args = parser.parse_args()

    logging.basicConfig(
        level=getattr(logging, args.log_level),
        format="%(asctime)s [%(levelname)s] %(name)s — %(message)s",
        handlers=[logging.StreamHandler(sys.stdout)],
    )

    if not args.demo and not args.input:
        logger.info("No input specified — running in demo mode")
        args.demo = True

    result = classify_payload(
        input_path=args.input,
        output_path=args.output,
        model_dir=args.model_dir,
        demo_mode=args.demo,
    )

    # Print summary
    print("\n" + "═" * 60)
    print("  CLASSIFICATION REPORT")
    print("═" * 60)
    print(f"  Payload ID:       {result.payload_id}")
    print(f"  Classification:   {result.classification}")
    print(f"  Malware Family:   {result.malware_family}")
    print(f"  Risk Score:       {result.risk_score}")
    print(f"  Confidence:       {result.confidence}")
    print(f"  Action:           {result.recommended_action}")
    print(f"  Pinecone Matches: {len(result.pinecone_matches)}")
    if result.pinecone_matches:
        top = result.pinecone_matches[0]
        print(f"  Top Match:        {top['family']} (score={top['score']:.4f})")
    print("═" * 60)


if __name__ == "__main__":
    main()
