# oracle_main.py - Oracle Backend para Medições Shelly
# Fase 1: Fundação e Infraestrutura Base

from fastapi import FastAPI, HTTPException, BackgroundTasks
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field
from typing import List, Optional, Dict, Any
from datetime import datetime, timezone
import logging
import json
import os
import hashlib
import httpx
import asyncio
import time
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.exceptions import InvalidSignature
from dotenv import load_dotenv
import uvicorn

# Carregar variáveis de ambiente
load_dotenv()

# Configurar logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("oracle-shelly")

app = FastAPI(
    title="Oracle Shelly Energy - CESS Integration", 
    version="1.0.0",
    description="Oracle para medições de energia de dispositivos Shelly com armazenamento CESS e blockchain WASM"
)

# Configurar CORS
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],  # Configurar adequadamente em produção
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# ============================================
# MODELOS PYDANTIC
# ============================================

class ShellyReading(BaseModel):
    """Leitura bruta do dispositivo Shelly"""
    device_id: str
    timestamp: datetime
    active_power: float  # Watts
    voltage: float      # Volts
    current: float      # Amperes
    frequency: float    # Hz
    energy_total: float # kWh total
    temperature: Optional[float] = None
    wifi_rssi: Optional[int] = None

class EnergyExcess(BaseModel):
    """Dados de excedente de energia calculado"""
    device_id: str
    timestamp: datetime
    excess_watts: float
    excess_kwh_period: float  # kWh no período
    calculation_period_minutes: int
    baseline_consumption: float  # Consumo base estimado
    total_generation: float     # Geração total medida

class OracleAttestation(BaseModel):
    """Atestado digital do Oracle"""
    oracle_id: str
    data_type: str  # "shelly_reading" | "energy_excess"
    raw_data: Dict[str, Any]
    processed_data: Dict[str, Any]
    collection_timestamp: datetime
    attestation_timestamp: datetime
    signature: str
    public_key_hash: str
    version: str = "1.0"

class MarketplaceEntry(BaseModel):
    """Entrada para o marketplace de energia"""
    seller_wallet: str
    excess_kwh: float
    price_per_kwh_wei: str
    total_price_wei: str
    evidence_fid: str  # FID do atestado no CESS
    valid_until: datetime
    oracle_signature: str

class CESSResponse(BaseModel):
    """Resposta padrão do CESS"""
    fid: str
    filename: str
    size: int
    cess_url: str
    success: bool

# ============================================
# CONFIGURAÇÕES GLOBAIS
# ============================================

class OracleConfig:
    """Configurações do Oracle"""
    def __init__(self):
        self.oracle_id = os.getenv("ORACLE_ID", "oracle-shelly-001")
        self.private_key = None
        self.public_key = None
        self.public_key_hash = None
        self.shelly_devices = json.loads(os.getenv("SHELLY_DEVICES", "[]"))
        self.collection_interval = int(os.getenv("COLLECTION_INTERVAL", "60"))  # segundos
        self.energy_calculation_window = int(os.getenv("ENERGY_CALC_WINDOW", "15"))  # minutos
        
        # Inicializar chaves criptográficas
        self._initialize_crypto()
    
    def _initialize_crypto(self):
        """Inicializar chaves públicas/privadas do Oracle"""
        private_key_path = os.getenv("ORACLE_PRIVATE_KEY_PATH", "./oracle_private_key.pem")
        
        if os.path.exists(private_key_path):
            # Carregar chave existente
            with open(private_key_path, "rb") as f:
                self.private_key = serialization.load_pem_private_key(
                    f.read(), password=None
                )
        else:
            # Gerar nova chave
            self.private_key = rsa.generate_private_key(
                public_exponent=65537,
                key_size=2048
            )
            
            # Salvar chave privada
            with open(private_key_path, "wb") as f:
                f.write(self.private_key.private_bytes(
                    encoding=serialization.Encoding.PEM,
                    format=serialization.PrivateFormat.PKCS8,
                    encryption_algorithm=serialization.NoEncryption()
                ))
        
        # Obter chave pública
        self.public_key = self.private_key.public_key()
        
        # Calcular hash da chave pública para identificação
        public_key_bytes = self.public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        )
        self.public_key_hash = hashlib.sha256(public_key_bytes).hexdigest()
        
        logger.info(f"Oracle initialized with public key hash: {self.public_key_hash}")

# Instância global da configuração
oracle_config = OracleConfig()

# ============================================
# FUNÇÕES AUXILIARES CESS
# ============================================

async def upload_to_cess(content: bytes, filename: str, content_type: str = "application/json") -> str:
    """Upload para CESS com credenciais do Oracle"""
    headers = {
        "Account": os.getenv("CESS_ACCOUNT"),
        "Message": os.getenv("CESS_MESSAGE"),
        "Signature": os.getenv("CESS_SIGNATURE"),
        "Territory": os.getenv("CESS_TERRITORY", "Oracle"),
    }
    
    if not all([headers["Account"], headers["Message"], headers["Signature"]]):
        raise HTTPException(status_code=500, detail="CESS credentials not configured")
    
    async with httpx.AsyncClient(timeout=60.0) as client:
        files = {'file': (filename, content, content_type)}
        cess_url = os.getenv("CESS_GATEWAY_URL") + "/file"
        
        response = await client.put(cess_url, files=files, headers=headers)
    
    if response.status_code == 200:
        try:
            response_data = response.json()
            fid = response_data.get("fid")
            if not fid:
                fid = hashlib.sha256(content).hexdigest()
        except:
            fid = hashlib.sha256(content).hexdigest()
        
        return fid
    else:
        raise HTTPException(
            status_code=503, 
            detail=f"CESS upload failed: {response.status_code} - {response.text}"
        )

async def fetch_from_cess(fid: str) -> bytes:
    """Buscar arquivo do CESS por FID"""
    async with httpx.AsyncClient(timeout=30.0) as client:
        cess_url = f"{os.getenv('CESS_GATEWAY_URL')}/file/{fid}"
        response = await client.get(cess_url)
    
    if response.status_code == 200:
        return response.content
    else:
        raise HTTPException(
            status_code=404, 
            detail=f"File not found in CESS: {fid}"
        )

# ============================================
# FUNÇÕES SHELLY
# ============================================

async def fetch_shelly_data(device_ip: str, device_id: str) -> ShellyReading:
    """Coletar dados de um dispositivo Shelly via API local"""
    try:
        async with httpx.AsyncClient(timeout=10.0) as client:
            # Endpoint para Shelly 1PM, 2.5, etc.
            response = await client.get(f"http://{device_ip}/status")
            
            if response.status_code != 200:
                raise Exception(f"Shelly returned status {response.status_code}")
            
            data = response.json()
            
            # Extrair dados específicos do Shelly (adaptar conforme modelo)
            meters = data.get("meters", [{}])
            meter = meters[0] if meters else {}
            
            wifi_sta = data.get("wifi_sta", {})
            temperature = data.get("temperature", 0)
            
            reading = ShellyReading(
                device_id=device_id,
                timestamp=datetime.now(timezone.utc),
                active_power=meter.get("power", 0.0),
                voltage=data.get("voltage", 220.0),  # Padrão brasileiro
                current=meter.get("power", 0.0) / 220.0,  # I = P/V
                frequency=50.0,  # Padrão brasileiro
                energy_total=meter.get("total", 0.0) / 1000.0,  # Converter Wh para kWh
                temperature=temperature,
                wifi_rssi=wifi_sta.get("rssi")
            )
            
            return reading
            
    except Exception as e:
        logger.error(f"Error fetching data from Shelly {device_id} at {device_ip}: {str(e)}")
        raise HTTPException(status_code=503, detail=f"Shelly device error: {str(e)}")

def validate_shelly_reading(reading: ShellyReading) -> bool:
    """Sanity checks nos dados do Shelly"""
    # Verificar timestamp (não mais que 5 minutos no futuro ou 1 hora no passado)
    now = datetime.now(timezone.utc)
    time_diff = abs((now - reading.timestamp).total_seconds())
    
    if time_diff > 3600:  # 1 hora
        logger.warning(f"Invalid timestamp for {reading.device_id}: {reading.timestamp}")
        return False
    
    # Verificar valores dentro de faixas esperadas
    if reading.active_power < 0 or reading.active_power > 50000:  # 0-50kW
        logger.warning(f"Invalid power reading: {reading.active_power}W")
        return False
    
    if reading.voltage < 100 or reading.voltage > 300:  # 100-300V
        logger.warning(f"Invalid voltage reading: {reading.voltage}V")
        return False
    
    if reading.energy_total < 0:
        logger.warning(f"Invalid energy total: {reading.energy_total}kWh")
        return False
    
    return True

def calculate_energy_excess(readings: List[ShellyReading], baseline_consumption: float = 200.0) -> Optional[EnergyExcess]:
    """Calcular excedente de energia baseado em leituras históricas"""
    if len(readings) < 2:
        return None
    
    # Ordenar por timestamp
    readings.sort(key=lambda x: x.timestamp)
    
    latest = readings[-1]
    previous = readings[-2]
    
    # Calcular diferença temporal em horas
    time_diff_hours = (latest.timestamp - previous.timestamp).total_seconds() / 3600
    
    if time_diff_hours <= 0:
        return None
    
    # Calcular energia consumida no período
    energy_diff_kwh = latest.energy_total - previous.energy_total
    
    # Estimar consumo base no período
    baseline_kwh_period = (baseline_consumption / 1000) * time_diff_hours  # W para kW
    
    # Calcular excedente (geração - consumo)
    excess_kwh = energy_diff_kwh - baseline_kwh_period
    excess_watts = latest.active_power - baseline_consumption
    
    if excess_kwh <= 0 or excess_watts <= 0:
        return None  # Não há excedente
    
    return EnergyExcess(
        device_id=latest.device_id,
        timestamp=latest.timestamp,
        excess_watts=excess_watts,
        excess_kwh_period=excess_kwh,
        calculation_period_minutes=int(time_diff_hours * 60),
        baseline_consumption=baseline_consumption,
        total_generation=latest.active_power
    )

# ============================================
# FUNÇÕES CRIPTOGRÁFICAS
# ============================================

def sign_data(data: Dict[str, Any]) -> str:
    """Assinar dados com a chave privada do Oracle"""
    # Serializar dados de forma determinística
    json_data = json.dumps(data, sort_keys=True, separators=(',', ':'))
    data_bytes = json_data.encode('utf-8')
    
    # Assinar
    signature = oracle_config.private_key.sign(
        data_bytes,
        padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()),
            salt_length=padding.PSS.MAX_LENGTH
        ),
        hashes.SHA256()
    )
    
    # Retornar como hex
    return signature.hex()

def verify_signature(data: Dict[str, Any], signature_hex: str, public_key_hash: str) -> bool:
    """Verificar assinatura digital"""
    try:
        # Verificar se é do Oracle correto
        if public_key_hash != oracle_config.public_key_hash:
            return False
        
        # Serializar dados
        json_data = json.dumps(data, sort_keys=True, separators=(',', ':'))
        data_bytes = json_data.encode('utf-8')
        
        # Converter assinatura
        signature = bytes.fromhex(signature_hex)
        
        # Verificar
        oracle_config.public_key.verify(
            signature,
            data_bytes,
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH
            ),
            hashes.SHA256()
        )
        
        return True
        
    except InvalidSignature:
        return False
    except Exception as e:
        logger.error(f"Signature verification error: {str(e)}")
        return False

# ============================================
# ENDPOINTS PRINCIPAIS
# ============================================

@app.get("/health")
async def health_check():
    """Health check do Oracle"""
    return {
        "status": "ok",
        "oracle_id": oracle_config.oracle_id,
        "public_key_hash": oracle_config.public_key_hash,
        "version": "1.0.0",
        "shelly_devices_configured": len(oracle_config.shelly_devices),
        "cess_connected": bool(os.getenv("CESS_ACCOUNT")),
        "timestamp": datetime.now(timezone.utc).isoformat()
    }

@app.get("/oracle/public-key")
async def get_public_key():
    """Obter chave pública do Oracle para verificação"""
    public_key_pem = oracle_config.public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )
    
    return {
        "oracle_id": oracle_config.oracle_id,
        "public_key_pem": public_key_pem.decode('utf-8'),
        "public_key_hash": oracle_config.public_key_hash,
        "algorithm": "RSA-2048-PSS-SHA256"
    }

@app.post("/oracle/collect-reading/{device_ip}")
async def collect_shelly_reading(device_ip: str, device_id: str = None):
    """Coletar leitura de um dispositivo Shelly específico"""
    try:
        if not device_id:
            device_id = f"shelly_{device_ip.replace('.', '_')}"
        
        logger.info(f"Collecting reading from Shelly {device_id} at {device_ip}")
        
        # Coletar dados do Shelly
        reading = await fetch_shelly_data(device_ip, device_id)
        
        # Validar dados
        if not validate_shelly_reading(reading):
            raise HTTPException(status_code=400, detail="Invalid Shelly reading data")
        
        # Criar atestado
        raw_data = reading.dict()
        processed_data = {
            "validated": True,
            "collection_method": "direct_api",
            "validation_checks_passed": True
        }
        
        attestation = OracleAttestation(
            oracle_id=oracle_config.oracle_id,
            data_type="shelly_reading",
            raw_data=raw_data,
            processed_data=processed_data,
            collection_timestamp=reading.timestamp,
            attestation_timestamp=datetime.now(timezone.utc),
            signature="",  # Será preenchido
            public_key_hash=oracle_config.public_key_hash
        )
        
        # Assinar atestado
        signing_data = {
            "oracle_id": attestation.oracle_id,
            "data_type": attestation.data_type,
            "raw_data": attestation.raw_data,
            "processed_data": attestation.processed_data,
            "collection_timestamp": attestation.collection_timestamp.isoformat(),
            "attestation_timestamp": attestation.attestation_timestamp.isoformat()
        }
        
        attestation.signature = sign_data(signing_data)
        
        # Upload para CESS
        attestation_json = attestation.json(indent=2)
        content = attestation_json.encode('utf-8')
        filename = f"attestation_{device_id}_{int(time.time())}.json"
        
        fid = await upload_to_cess(content, filename)
        
        logger.info(f"✅ Shelly reading attested and stored: {fid}")
        
        return {
            "success": True,
            "device_id": device_id,
            "reading": reading,
            "attestation_fid": fid,
            "oracle_signature": attestation.signature,
            "cess_url": f"{os.getenv('CESS_GATEWAY_URL')}/file/{fid}"
        }
        
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error collecting Shelly reading: {str(e)}")
        raise HTTPException(status_code=500, detail=str(e))

@app.get("/oracle/attestation/{fid}")
async def get_attestation(fid: str):
    """Buscar e verificar um atestado do CESS"""
    try:
        # Buscar no CESS
        content = await fetch_from_cess(fid)
        attestation_data = json.loads(content.decode('utf-8'))
        
        # Verificar assinatura
        signing_data = {
            "oracle_id": attestation_data["oracle_id"],
            "data_type": attestation_data["data_type"],
            "raw_data": attestation_data["raw_data"],
            "processed_data": attestation_data["processed_data"],
            "collection_timestamp": attestation_data["collection_timestamp"],
            "attestation_timestamp": attestation_data["attestation_timestamp"]
        }
        
        signature_valid = verify_signature(
            signing_data,
            attestation_data["signature"],
            attestation_data["public_key_hash"]
        )
        
        return {
            "fid": fid,
            "attestation": attestation_data,
            "signature_valid": signature_valid,
            "oracle_trusted": attestation_data["public_key_hash"] == oracle_config.public_key_hash
        }
        
    except Exception as e:
        logger.error(f"Error fetching attestation: {str(e)}")
        raise HTTPException(status_code=500, detail=str(e))

# ============================================
# STARTUP
# ============================================

@app.on_event("startup")
async def startup_event():
    """Inicialização do Oracle"""
    logger.info("🚀 Starting Oracle Shelly Energy System")
    logger.info(f"📊 Oracle ID: {oracle_config.oracle_id}")
    logger.info(f"🔑 Public Key Hash: {oracle_config.public_key_hash}")
    logger.info(f"⚡ Configured Shelly devices: {len(oracle_config.shelly_devices)}")
    
    # Verificar conectividade CESS
    if os.getenv("CESS_ACCOUNT"):
        logger.info("✅ CESS credentials configured")
    else:
        logger.warning("⚠️ CESS credentials missing")
    
    logger.info("✅ Oracle initialized and ready for energy attestations!")

if __name__ == "__main__":
    host = os.getenv("ORACLE_HOST", "0.0.0.0")
    port = int(os.getenv("ORACLE_PORT", "8001"))
    
    uvicorn.run(app, host=host, port=port, reload=False)
