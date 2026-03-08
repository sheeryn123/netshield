# NetShield

ML-Powered Network Intrusion Detection System with real-time traffic analysis, threat classification, and alert management.

## Architecture

### Core Components

- **Data Pipeline** - Scapy packet capture, Kafka streaming, PCAP batch analysis
- **ML Models** - XGBoost + Random Forest ensemble classifier, PyTorch autoencoder for anomaly detection
- **Backend** - FastAPI with async PostgreSQL (TimescaleDB), Redis, JWT auth, WebSocket
- **Frontend** - React + D3.js dashboards, real-time traffic visualization
- **Alerting** - Severity classification, deduplication, SIEM/syslog export, email/webhook notifications

### Threat Categories

| Category | Description |
|----------|-------------|
| `normal` | Benign traffic |
| `dos` | Denial of Service attacks |
| `probe` | Network reconnaissance/scanning |
| `r2l` | Remote to Local attacks |
| `u2r` | User to Root privilege escalation |

## Quick Start

```bash
# Clone and start all services
git clone <repo-url> && cd netshield
cp .env.example .env
docker compose up -d

# Access the application
# Frontend: http://localhost:3000
# API docs: http://localhost:8000/api/docs
```

## Development

### Backend

```bash
cd backend
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt

# Run server
uvicorn app.main:app --reload --port 8000

# Run tests
python -m pytest tests/ -v

# Train ML models
python -c "from app.ml.trainer import TrainingPipeline; p = TrainingPipeline(); p.train_from_file('data/KDDTrain+.csv', cv_folds=5)"
```

### Frontend

```bash
cd frontend
npm install
npm run dev    # http://localhost:3000
npm run build  # Production build
```

## ML Pipeline

The feature extractor computes 41 NSL-KDD-compatible features per packet/connection:

- Basic: duration, protocol_type, service, flag, src_bytes, dst_bytes
- Content: hot, num_failed_logins, logged_in, num_compromised
- Time-window: count, srv_count, serror_rate, same_srv_rate
- Host-based: dst_host_count, dst_host_srv_count, dst_host_serror_rate

### Training

```python
from app.ml.trainer import TrainingPipeline

pipeline = TrainingPipeline(model_dir="./models")
results = pipeline.train_from_file("KDDTrain+.csv", cv_folds=5)
print(results["classifier_evaluation"]["accuracy"])
```

## API Endpoints

| Method | Path | Description |
|--------|------|-------------|
| POST | `/api/auth/register` | Register user |
| POST | `/api/auth/login` | Authenticate |
| GET | `/api/traffic/packets` | Query packets |
| GET | `/api/traffic/flows` | Query flows |
| GET | `/api/alerts` | List alerts |
| PATCH | `/api/alerts/{id}` | Update alert |
| GET | `/api/threats/events` | Threat events |
| GET | `/api/threats/stats` | Threat statistics |
| GET | `/api/dashboard/stats` | Dashboard data |
| POST | `/api/pcap/upload` | Analyze PCAP file |
| WS | `/ws/traffic` | Real-time traffic feed |

## Configuration

All settings are in `.env`. Key variables:

- `DATABASE_URL` - PostgreSQL connection string
- `REDIS_URL` - Redis connection
- `KAFKA_BOOTSTRAP_SERVERS` - Kafka brokers
- `JWT_SECRET_KEY` - Token signing key (change in production)
- `CAPTURE_INTERFACE` - Network interface for live capture
- `ANOMALY_THRESHOLD` - Autoencoder anomaly detection threshold

## License

MIT
