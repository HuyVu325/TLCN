#!/usr/bin/env bash
# One-shot setup for the Hybrid IDS ML branch.
#
# Run as a normal sudo-capable user from anywhere:
#   bash scripts/setup_all.sh
#
# Optional environment variables:
#   IFACE=ens4            interface used in the final hint / AUTO_START
#   AUTO_START=1          start the pipeline at the end (uses IFACE)
#   SKIP_TESTS=1          skip pytest
#   SKIP_ES=1             skip Elasticsearch installation/configuration
#
# The script does NOT configure the switch/SPAN and does NOT train unless a
# model is missing and raw CICIDS data is already present.

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

IFACE="${IFACE:-ens4}"
AUTO_START="${AUTO_START:-0}"
SKIP_TESTS="${SKIP_TESTS:-0}"
SKIP_ES="${SKIP_ES:-0}"

log()  { printf '\n==> %s\n' "$*"; }
warn() { printf '\n[WARN] %s\n' "$*" >&2; }
die()  { printf '\n[ERROR] %s\n' "$*" >&2; exit 1; }

models_complete() {
  [ -f models/model.joblib ] \
    && [ -f models/metadata.json ] \
    && [ -f models/window_model.joblib ] \
    && [ -f models/window_metadata.json ]
}

[ "$(id -u)" -ne 0 ] || die "Chay bang user thuong co sudo, khong chay truc tiep bang root."
command -v sudo >/dev/null 2>&1 || die "Can sudo."
command -v apt-get >/dev/null 2>&1 || die "Script nay danh cho Ubuntu/Debian."

export DEBIAN_FRONTEND=noninteractive
APT_OPTS=(-o DPkg::Lock::Timeout=300)

apt_update() {
  sudo apt-get "${APT_OPTS[@]}" update
}

apt_install() {
  sudo apt-get "${APT_OPTS[@]}" install -y "$@"
}

log "Cai goi he thong"
apt_update
apt_install \
  python3 python3-venv python3-pip git curl ca-certificates gnupg \
  unzip tcpdump tmux dos2unix software-properties-common \
  libpcap0.8 libpcap-dev

if ! apt-cache show openjdk-8-jdk-headless >/dev/null 2>&1; then
  log "Bat universe de cai Java 8"
  sudo add-apt-repository -y universe
  apt_update
fi
apt_install openjdk-8-jdk-headless

log "Tao Python venv va cai requirements"
if [ ! -x .venv/bin/python ] || ! .venv/bin/python -c "import sys" >/dev/null 2>&1; then
  rm -rf .venv
  python3 -m venv .venv
fi
.venv/bin/python -m pip install --upgrade pip
.venv/bin/python -m pip install -r requirements.txt

log "Kiem tra model"
if ! models_complete; then
  if compgen -G "data/cicids2017_relabel/raw/*.csv" >/dev/null; then
    if [ ! -f data/cicids2017_relabel/MANIFEST.sha256 ]; then
      bash scripts/make_manifest.sh
    fi
    log "Thieu model; train tu du lieu raw (co the mat vai phut)"
    .venv/bin/python src/train.py --config config.yaml
  else
    warn "Thieu models/model.joblib hoac models/window_model.joblib."
    warn "Hay copy model vao models/, hoac dat CICIDS raw vao data/cicids2017_relabel/raw/ roi chay:"
    warn "  .venv/bin/python src/train.py --config config.yaml"
  fi
fi

if [ "$SKIP_TESTS" != "1" ]; then
  log "Chay test"
  .venv/bin/python -m pytest -q || die "Test that bai; xem output phia tren."
fi

log "Cai CICFlowMeter (GintsEngelen 4.0)"
CFM_DIR=/opt/cicflowmeter/CICFlowMeter
CFM_BIN="$CFM_DIR/build/install/CICFlowMeter/bin/cfm"

[ -x /usr/lib/jvm/java-8-openjdk-amd64/bin/java ] || die "Khong tim thay Java 8."

sudo mkdir -p /opt/cicflowmeter
sudo chown -R "$USER:$USER" /opt/cicflowmeter

if [ ! -d "$CFM_DIR/.git" ] && [ ! -x "$CFM_BIN" ]; then
  if [ -d "$CFM_DIR" ]; then
    warn "$CFM_DIR ton tai nhung khong phai git clone; doi ten de clone lai."
    mv "$CFM_DIR" "$CFM_DIR.bak.$(date +%s)"
  fi
  git clone https://github.com/GintsEngelen/CICFlowMeter.git "$CFM_DIR"
fi

if [ ! -x "$CFM_BIN" ]; then
  log "Build CICFlowMeter bang installDist"
  (
    cd "$CFM_DIR"
    export JAVA_HOME=/usr/lib/jvm/java-8-openjdk-amd64
    export PATH="$JAVA_HOME/bin:$PATH"
    chmod +x gradlew
    ./gradlew --no-daemon installDist
  )
else
  log "CICFlowMeter da build; bo qua installDist"
fi

[ -x "$CFM_BIN" ] || die "CICFlowMeter installDist that bai."

sudo tee /usr/local/bin/cfm-run >/dev/null <<'EOS'
#!/usr/bin/env bash
set -euo pipefail

BASE=/opt/cicflowmeter/CICFlowMeter
BIN_DIR="$BASE/build/install/CICFlowMeter/bin"

if [ ! -x "$BIN_DIR/cfm" ]; then
  BIN_DIR=$(ls -d "$BASE"/build/distributions/CICFlowMeter-*/bin 2>/dev/null | head -n1 || true)
fi

if [ -z "${BIN_DIR:-}" ] || [ ! -x "$BIN_DIR/cfm" ]; then
  echo "Khong tim thay CICFlowMeter; chay ./gradlew installDist trong /opt/cicflowmeter/CICFlowMeter" >&2
  exit 1
fi

cd "$BIN_DIR"
export JAVA_HOME="${JAVA_HOME:-/usr/lib/jvm/java-8-openjdk-amd64}"
exec ./cfm "$1" "$2"
EOS
sudo chmod +x /usr/local/bin/cfm-run

if [ "$SKIP_ES" != "1" ]; then
  log "Cai/cau hinh Elasticsearch 8.x"

  if ! dpkg -s elasticsearch >/dev/null 2>&1; then
    curl -fsSL https://artifacts.elastic.co/GPG-KEY-elasticsearch \
      | sudo gpg --dearmor --yes -o /usr/share/keyrings/elasticsearch-keyring.gpg

    echo "deb [signed-by=/usr/share/keyrings/elasticsearch-keyring.gpg] https://artifacts.elastic.co/packages/8.x/apt stable main" \
      | sudo tee /etc/apt/sources.list.d/elastic-8.x.list >/dev/null

    apt_update
    apt_install elasticsearch
  fi

  ES_YML=/etc/elasticsearch/elasticsearch.yml
  ES_HEAP=/etc/elasticsearch/jvm.options.d/heap.options
  ES_HEAP_MB=512

  es_running() {
    curl -sf http://localhost:9200 >/dev/null 2>&1
  }

  es_config_ok() {
    [ -f "$ES_YML" ] || return 1
    grep -qx 'cluster.name: hybrid-ids-lab' "$ES_YML" || return 1
    grep -qx 'node.name: ids-node' "$ES_YML" || return 1
    grep -qx 'network.host: 127.0.0.1' "$ES_YML" || return 1
    grep -qx 'discovery.type: single-node' "$ES_YML" || return 1
    grep -qx 'xpack.security.enabled: false' "$ES_YML" || return 1
    grep -qx 'xpack.security.http.ssl.enabled: false' "$ES_YML" || return 1
    grep -qx 'xpack.security.transport.ssl.enabled: false' "$ES_YML" || return 1
    grep -qx 'xpack.ml.enabled: false' "$ES_YML" || return 1
    grep -qx 'path.data: /var/lib/elasticsearch' "$ES_YML" || return 1
    grep -qx 'path.logs: /var/log/elasticsearch' "$ES_YML" || return 1
    [ -f "$ES_HEAP" ] || return 1
    grep -qx -- "-Xms${ES_HEAP_MB}m" "$ES_HEAP" || return 1
    grep -qx -- "-Xmx${ES_HEAP_MB}m" "$ES_HEAP" || return 1
    return 0
  }

  if [ "$(sysctl -n vm.max_map_count 2>/dev/null || true)" != "262144" ]; then
    echo 'vm.max_map_count=262144' | sudo tee /etc/sysctl.d/99-elasticsearch.conf >/dev/null
    sudo sysctl --system >/dev/null
  fi

  if es_config_ok; then
    log "Elasticsearch config da dung; khong ghi de cau hinh"
  else
    log "Elasticsearch config chua dung; cap nhat cau hinh"

    sudo systemctl stop elasticsearch 2>/dev/null || true
    if pgrep -f 'org.elasticsearch.bootstrap.Elasticsearch' >/dev/null 2>&1; then
      sudo pkill -f 'org.elasticsearch.bootstrap.Elasticsearch' 2>/dev/null || true
      sleep 2
    fi

    sudo mkdir -p /var/lib/elasticsearch /var/log/elasticsearch
    sudo chown -R elasticsearch:elasticsearch /var/lib/elasticsearch /var/log/elasticsearch

    sudo cp "$ES_YML" "$ES_YML.bak.$(date +%s)" 2>/dev/null || true

    sudo tee "$ES_YML" >/dev/null <<'EOS'
cluster.name: hybrid-ids-lab
node.name: ids-node
network.host: 127.0.0.1
discovery.type: single-node
xpack.security.enabled: false
xpack.security.http.ssl.enabled: false
xpack.security.transport.ssl.enabled: false
xpack.ml.enabled: false
path.data: /var/lib/elasticsearch
path.logs: /var/log/elasticsearch
EOS

    sudo chown root:elasticsearch "$ES_YML"
    sudo chmod 660 "$ES_YML"

    sudo mkdir -p /etc/elasticsearch/jvm.options.d
    printf -- "-Xms${ES_HEAP_MB}m\n-Xmx${ES_HEAP_MB}m\n" \
      | sudo tee "$ES_HEAP" >/dev/null

    # Remove auto-generated transport SSL secrets left by the first ES start.
    for key in \
      xpack.security.transport.ssl.keystore.secure_password \
      xpack.security.transport.ssl.truststore.secure_password
    do
      sudo -u elasticsearch env ES_PATH_CONF=/etc/elasticsearch \
        /usr/share/elasticsearch/bin/elasticsearch-keystore remove "$key" \
        >/dev/null 2>&1 || true
    done
  fi

  sudo systemctl daemon-reload
  sudo systemctl enable elasticsearch >/dev/null
  sudo systemctl reset-failed elasticsearch 2>/dev/null || true

  if es_running; then
    log "Elasticsearch dang chay; bo qua restart"
  else
    log "Khoi dong Elasticsearch"
    sudo systemctl start elasticsearch
  fi

  es_ok=0
  for _ in $(seq 1 60); do
    if es_running; then
      es_ok=1
      break
    fi
    sleep 2
  done

  if [ "$es_ok" -ne 1 ]; then
    sudo tail -n 120 /var/log/elasticsearch/*.log 2>/dev/null || true
    die "Elasticsearch khong khoi dong duoc."
  fi
fi

log "Tao config.extract.yaml"
TMP_CONFIG_EXTRACT="$(mktemp)"
trap 'rm -f "$TMP_CONFIG_EXTRACT"' EXIT

.venv/bin/python - "$TMP_CONFIG_EXTRACT" <<'PY'
import sys
from pathlib import Path
import yaml

src = Path("config.yaml")
out = Path(sys.argv[1])

base = yaml.safe_load(src.read_text(encoding="utf-8"))
if not isinstance(base, dict):
    raise SystemExit("config.yaml khong hop le")

data = {}
for key, value in base.items():
    if key != "extractor":
        data[key] = value

extractor = dict(base.get("extractor") or {})
extractor.update({
    "path": "/usr/local/bin/cfm-run",
    "command": '"{extractor}" "{pcap}" "{output_dir}"',
    "version": "engelen-2021",
})
data["extractor"] = extractor

out.write_text(
    yaml.safe_dump(data, sort_keys=False, allow_unicode=True),
    encoding="utf-8",
)

a = yaml.safe_load(src.read_text(encoding="utf-8"))
b = yaml.safe_load(out.read_text(encoding="utf-8"))
a.pop("extractor", None)
b.pop("extractor", None)
if a != b:
    raise SystemExit("config.extract.yaml khac config.yaml ngoai extractor")

print("config.extract.yaml OK (chi khac extractor)")
PY

if [ -f config.extract.yaml ] && cmp -s "$TMP_CONFIG_EXTRACT" config.extract.yaml; then
  log "config.extract.yaml khong thay doi; bo qua ghi"
  rm -f "$TMP_CONFIG_EXTRACT"
else
  mv "$TMP_CONFIG_EXTRACT" config.extract.yaml
  chmod 644 config.extract.yaml 2>/dev/null || true
  log "config.extract.yaml da cap nhat"
fi

log "Chuan bi thu muc runtime va quyen"
mkdir -p data/runtime/pcaps data/runtime/flows data/runtime/state data/runtime/spool logs
chmod +x idsctl 2>/dev/null || true
if compgen -G "scripts/*.sh" >/dev/null; then
  chmod +x scripts/*.sh
fi

log "Kiem tra nhanh cau hinh"
if grep -q 'localhost:9200' config.yaml; then
  echo "Elasticsearch host: localhost:9200"
else
  warn "config.yaml khong tro toi localhost:9200; kiem tra elasticsearch.hosts."
fi

.venv/bin/python - <<'PY'
from pathlib import Path
for path in (
    "models/model.joblib",
    "models/metadata.json",
    "models/window_model.joblib",
    "models/window_metadata.json",
):
    print(f"{path}: {'OK' if Path(path).is_file() else 'MISSING'}")
PY

MODELS_OK=0
if models_complete; then
  MODELS_OK=1
fi

log "HOAN TAT"
echo "Project       : $ROOT"
echo "CICFlowMeter  : /usr/local/bin/cfm-run"
echo "Config extract: config.extract.yaml"
if [ "$SKIP_ES" = "1" ]; then
  echo "Elasticsearch : SKIPPED (detect se ghi spool JSONL)"
else
  echo "Elasticsearch : http://localhost:9200"
fi
if [ "$MODELS_OK" -eq 1 ]; then
  echo "Models        : OK"
else
  echo "Models        : MISSING - xem canh bao o tren"
fi
echo
echo "Buoc tiep theo:"
echo "  IFACE=${IFACE} ./idsctl start"
echo "  ./idsctl status"
echo "  ./idsctl logs"
echo
echo "Kiem tra ket qua:"
echo "  curl -s 'http://localhost:9200/_cat/indices/ids-ml-*?v'"
echo "  data/runtime/spool/  (neu chua co Elasticsearch)"
echo
echo "Luu y: SPAN/switch khong nam trong repo; hay cau hinh mirror ve interface ${IFACE}."

if [ "$AUTO_START" = "1" ]; then
  log "AUTO_START=1: bat pipeline voi IFACE=$IFACE"
  IFACE="$IFACE" ./idsctl start
fi
