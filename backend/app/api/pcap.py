"""PCAP file upload and analysis endpoints."""

import os
import uuid
from collections import Counter
from typing import Dict, Any

from fastapi import APIRouter, Depends, HTTPException, UploadFile, File, status
from sqlalchemy.ext.asyncio import AsyncSession

from app.dependencies import get_db, get_current_user
from app.models.user import User
from app.schemas.traffic import PcapAnalysisResponse, ProtocolDistribution

router = APIRouter()

UPLOAD_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(__file__))), "uploads")


@router.post("/upload", response_model=PcapAnalysisResponse)
async def upload_pcap(
    file: UploadFile = File(...),
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    """Upload and analyze a PCAP file."""
    if not file.filename.endswith((".pcap", ".pcapng", ".cap")):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="File must be a PCAP file (.pcap, .pcapng, .cap)",
        )

    # Save uploaded file
    os.makedirs(UPLOAD_DIR, exist_ok=True)
    file_id = str(uuid.uuid4())
    file_path = os.path.join(UPLOAD_DIR, f"{file_id}_{file.filename}")

    content = await file.read()
    if len(content) > 100 * 1024 * 1024:  # 100 MB limit
        raise HTTPException(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            detail="File size exceeds 100 MB limit",
        )

    with open(file_path, "wb") as f:
        f.write(content)

    # Analyze the PCAP
    try:
        analysis = await _analyze_pcap(file_path)
    except Exception as e:
        os.remove(file_path)
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=f"Failed to parse PCAP file: {str(e)}",
        )

    analysis["filename"] = file.filename
    return PcapAnalysisResponse(**analysis)


async def _analyze_pcap(file_path: str) -> Dict[str, Any]:
    """Parse a PCAP file and return analysis results."""
    try:
        from app.capture.pcap_reader import PcapReader
        from app.ml.feature_extractor import FeatureExtractor

        reader = PcapReader()
        packets = reader.read_pcap(file_path)

        extractor = FeatureExtractor()
        protocol_counter: Counter = Counter()
        prediction_counter: Counter = Counter()
        ip_counter: Counter = Counter()
        total_bytes = 0
        threats_detected = 0
        anomalies_detected = 0
        timestamps = []

        for pkt_data in packets:
            proto = pkt_data.get("protocol_name", "UNKNOWN")
            protocol_counter[proto] += 1
            total_bytes += pkt_data.get("packet_size", 0)
            ip_counter[pkt_data.get("src_ip", "unknown")] += 1

            if pkt_data.get("timestamp"):
                timestamps.append(pkt_data["timestamp"])

            prediction = pkt_data.get("prediction", "normal")
            prediction_counter[prediction] += 1
            if prediction != "normal":
                threats_detected += 1
            if pkt_data.get("is_anomaly", False):
                anomalies_detected += 1

        total_packets = sum(protocol_counter.values())
        duration = 0.0
        if len(timestamps) >= 2:
            duration = max(timestamps) - min(timestamps)

        proto_total = total_packets or 1
        protocols = [
            ProtocolDistribution(
                protocol=proto,
                count=count,
                percentage=round(count / proto_total * 100, 2),
            )
            for proto, count in protocol_counter.most_common(10)
        ]

        top_talkers = [
            {"ip": ip, "packets": count}
            for ip, count in ip_counter.most_common(10)
        ]

        return {
            "total_packets": total_packets,
            "duration": duration,
            "protocols": protocols,
            "threats_detected": threats_detected,
            "anomalies_detected": anomalies_detected,
            "predictions": dict(prediction_counter),
            "top_talkers": top_talkers,
        }

    except ImportError:
        # Fallback if scapy is not available
        return {
            "total_packets": 0,
            "duration": 0.0,
            "protocols": [],
            "threats_detected": 0,
            "anomalies_detected": 0,
            "predictions": {},
            "top_talkers": [],
        }


@router.get("/files")
async def list_pcap_files(
    current_user: User = Depends(get_current_user),
):
    """List uploaded PCAP files."""
    if not os.path.exists(UPLOAD_DIR):
        return {"files": []}

    files = []
    for fname in os.listdir(UPLOAD_DIR):
        fpath = os.path.join(UPLOAD_DIR, fname)
        stat = os.stat(fpath)
        files.append({
            "filename": fname,
            "size_bytes": stat.st_size,
            "uploaded_at": stat.st_mtime,
        })

    files.sort(key=lambda x: x["uploaded_at"], reverse=True)
    return {"files": files}
