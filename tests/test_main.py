"""Tests de main.py : la démonstration complète tourne et réussit."""

import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent


def run(*args, stdin=None):
    # --sans-tests : sinon main.py relancerait pytest depuis pytest
    return subprocess.run(
        [sys.executable, "main.py", "--sans-tests", *args],
        cwd=ROOT, capture_output=True, text=True, timeout=120, input=stdin,
    )


@pytest.fixture(scope="module")
def demo():
    r = run()
    assert r.returncode == 0, r.stdout + r.stderr
    return r.stdout


def test_etape_hierarchie(demo):
    assert "ÉTAPE 1" in demo
    assert "CN=TrustChain Root CA" in demo and "[CA, pathLen=0]" in demo


def test_dossier_choisi(tmp_path):
    r = run(str(tmp_path / "pki"))
    assert r.returncode == 0, r.stdout + r.stderr
    assert (tmp_path / "pki" / "server-chain.pem").exists()


def test_etape_banc_de_test(demo):
    assert "ÉTAPE 2" in demo
    assert "TrustChain conforme au verdict attendu : 16/16" in demo


def test_etape_attaque(demo):
    assert "ÉTAPE 3" in demo
    assert "validateur naïf (sans basicConstraints) : ACCEPTÉ" in demo
    assert "validateur TrustChain                    : REFUSÉ" in demo


def test_etape_https(demo):
    assert "ÉTAPE 4" in demo
    assert "Client authentifié : client@trustchain.local" in demo
    assert "anonyme refusé, client 200, client révoqué refusé" in demo


def test_etape_ocsp(demo):
    assert "ÉTAPE 5" in demo
    assert "GOOD / REVOKED / UNKNOWN / UNAUTHORIZED" in demo


def test_etape_transparence(demo):
    assert "ÉTAPE 6" in demo
    assert "Inclus dans le journal 'TrustChain Log' (feuille 5/12" in demo
    assert "certificat absent du journal" in demo


def test_etape_mldsa(demo):
    assert "ÉTAPE 7" in demo
    assert "ml-dsa-87" in demo
    assert "[OK   ] ML-DSA" in demo


def test_sans_tests_saute_pytest(demo):
    assert "ÉTAPE 8" not in demo
    assert "7/7 étapes réussies" in demo


def test_pause_attend_entree():
    r = run("--pause", stdin="\n" * 8)
    assert r.returncode == 0, r.stdout + r.stderr
    assert r.stdout.count("[Entrée] pour continuer") == 7
