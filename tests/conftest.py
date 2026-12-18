import os
import tempfile

os.environ.setdefault("BROKER_DATA_DIR", tempfile.mkdtemp(prefix="broker-test-"))
os.environ.setdefault("DATABASE_URL", "sqlite+aiosqlite:///" + os.path.join(os.environ["BROKER_DATA_DIR"], "test.db"))
os.environ.setdefault("BROKER_SECRET", "test-secret")
os.environ.setdefault("BROKER_ADMIN_USERNAME", "admin")
os.environ.setdefault("BROKER_ADMIN_PASSWORD", "test-password")
os.environ.setdefault("LEARNING_DAYS", "0")
os.environ.setdefault("LEARNING_MIN_REQUESTS", "0")
os.environ.setdefault("PURPOSE_SAMPLE_RATE", "0")
