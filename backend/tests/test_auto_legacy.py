"""Probes de regressão da marcação automática de legado (issue #9).

Run in the PR backend container: python -m unittest discover -s tests -v
"""

import unittest
from datetime import datetime, timedelta

from sqlalchemy import create_engine, null
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.api import hosts
from app.core.database import Base, Host


class AutoLegacyTests(unittest.TestCase):
    def setUp(self):
        engine = create_engine(
            "sqlite:///:memory:", poolclass=StaticPool,
            connect_args={"check_same_thread": False},
        )
        self.addCleanup(engine.dispose)
        Base.metadata.create_all(engine)
        self.sessions = sessionmaker(bind=engine, expire_on_commit=False)
        self.db = self.sessions()
        self.addCleanup(self.db.close)

    def add_host(self, hostname, last_seen=None, created_at=None):
        host = Host(
            hostname=hostname, status="unknown", so_type="unknown",
            is_legacy=False, last_seen=last_seen, created_at=created_at,
        )
        self.db.add(host)
        self.db.commit()
        return host.id

    def get(self, host_id):
        self.db.expire_all()
        return self.db.query(Host).filter(Host.id == host_id).first()

    def test_nunca_coletado_antigo_vira_legado(self):
        old = datetime.utcnow() - timedelta(days=hosts.LEGACY_DAYS + 5)
        host_id = self.add_host("NUNCA-ANTIGO", last_seen=None, created_at=old)
        hosts._auto_legacy_check(self.db)
        host = self.get(host_id)
        self.assertTrue(host.is_legacy)
        self.assertIsNotNone(host.legacy_since)

    def test_nunca_coletado_recente_continua_ativo(self):
        recent = datetime.utcnow() - timedelta(days=hosts.LEGACY_DAYS - 5)
        host_id = self.add_host("NUNCA-RECENTE", last_seen=None, created_at=recent)
        hosts._auto_legacy_check(self.db)
        self.assertFalse(self.get(host_id).is_legacy)

    def test_regra_para_last_seen_preenchido_inalterada(self):
        old = datetime.utcnow() - timedelta(days=hosts.LEGACY_DAYS + 5)
        recent = datetime.utcnow() - timedelta(days=hosts.LEGACY_DAYS - 5)
        antigo = self.add_host("VISTO-ANTIGO", last_seen=old, created_at=recent)
        recente = self.add_host("VISTO-RECENTE", last_seen=recent, created_at=old)
        hosts._auto_legacy_check(self.db)
        # última coleta manda: created_at recente não salva quem não é visto há 90+ dias
        self.assertTrue(self.get(antigo).is_legacy)
        # created_at antigo não condena quem foi visto recentemente
        self.assertFalse(self.get(recente).is_legacy)

    def test_sem_last_seen_e_sem_created_at_nao_vira_legado(self):
        host_id = self.add_host("SEM-DATA", last_seen=None, created_at=None)
        # O modelo tem default=datetime.utcnow em created_at: o insert pelo ORM
        # preenche a data. Grava NULL real na coluna para exercitar o cenário.
        self.db.query(Host).filter(Host.id == host_id).update(
            {Host.created_at: null()}
        )
        self.db.commit()
        host = self.get(host_id)
        self.assertIsNone(host.last_seen)
        self.assertIsNone(host.created_at)
        hosts._auto_legacy_check(self.db)
        self.assertFalse(self.get(host_id).is_legacy)

    def test_restore_de_nunca_coletado_nao_re_marca(self):
        old = datetime.utcnow() - timedelta(days=hosts.LEGACY_DAYS + 5)
        host_id = self.add_host("RESTAURA", last_seen=None, created_at=old)
        hosts._auto_legacy_check(self.db)
        self.assertTrue(self.get(host_id).is_legacy)
        hosts.restore_host(host_id, db=self.db)
        host = self.get(host_id)
        self.assertFalse(host.is_legacy)
        self.assertIsNone(host.legacy_since)
        self.assertIsNotNone(host.last_seen)
        # checagem seguinte não re-marca (restore define last_seen = agora)
        hosts._auto_legacy_check(self.db)
        self.assertFalse(self.get(host_id).is_legacy)


if __name__ == "__main__":
    unittest.main()
