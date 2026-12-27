import json
from concurrent.futures import ThreadPoolExecutor

from panicreset.secureio import secure_read


def test_normal_and_duress_credentials_are_separate(enrolled_auth):
    assert enrolled_auth.authenticate("normal passphrase 2026") is True
    assert enrolled_auth.authenticate("invalid passphrase 2026") is False


def test_duress_credential_activates_persistent_emergency_state(enrolled_auth):
    assert enrolled_auth.authenticate("duress passphrase 2026") is True
    assert enrolled_auth.authenticate("normal passphrase 2026") is False
    assert enrolled_auth.authenticate("duress passphrase 2026") is True
    state = json.loads(secure_read(enrolled_auth.storage_path))["state"]
    assert state == "emergency"


def test_duress_is_accepted_by_compatibility_verifier(enrolled_auth):
    assert enrolled_auth.verify_password("duress passphrase 2026") is True


def test_setup_refuses_same_credentials(auth_factory):
    auth = auth_factory()
    try:
        auth.setup("identical passphrase", "identical passphrase")
    except ValueError as error:
        assert "different" in str(error)
    else:
        raise AssertionError("identical credentials were accepted")


def test_setup_refuses_short_passwords(auth_factory):
    auth = auth_factory()
    try:
        auth.setup("short", "another short")
    except ValueError:
        pass
    else:
        raise AssertionError("short credential was accepted")


def test_setup_is_not_an_overwrite_operation(enrolled_auth):
    try:
        enrolled_auth.setup("new normal passphrase", "new duress passphrase")
    except FileExistsError:
        pass
    else:
        raise AssertionError("enrollment unexpectedly overwrote existing credentials")


def test_normal_password_can_be_changed_without_changing_duress(enrolled_auth):
    assert enrolled_auth.change_password("normal passphrase 2026", "new normal passphrase 2026") is True
    assert enrolled_auth.authenticate("new normal passphrase 2026") is True
    assert enrolled_auth.authenticate("normal passphrase 2026") is False
    assert enrolled_auth.authenticate("duress passphrase 2026") is True


def test_using_duress_credential_during_password_change_activates_emergency(enrolled_auth):
    assert enrolled_auth.change_password("duress passphrase 2026", "new normal passphrase 2026") is False
    assert enrolled_auth.authenticate("normal passphrase 2026") is False


def test_concurrent_normal_authentication_is_serialized(enrolled_auth):
    password = "normal passphrase 2026"
    with ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(enrolled_auth.authenticate, [password] * 4))
    assert results == [True] * 4


def test_corrupt_config_fails_closed(enrolled_auth):
    from panicreset.secureio import atomic_write

    atomic_write(enrolled_auth.storage_path, b"{not-json\n")
    assert enrolled_auth.authenticate("normal passphrase 2026") is False
    assert enrolled_auth.unlock_vault_key("normal passphrase 2026") is None


def test_failure_backoff_does_not_block_correct_credential(auth_factory):
    now = [1000.0]
    auth = auth_factory(clock=lambda: now[0])
    auth.setup("normal passphrase 2026", "duress passphrase 2026")
    for _ in range(6):
        auth.authenticate("incorrect passphrase 2026")
    assert auth.authenticate("normal passphrase 2026") is True


def test_missing_credentials_is_unavailable(auth_factory):
    assert auth_factory().authenticate("normal passphrase 2026") is False


def test_invalid_attempts_apply_bounded_backoff(auth_factory):
    now = [1000.0]
    delays = []
    auth = auth_factory(clock=lambda: now[0], sleeper=delays.append)
    auth.setup("normal passphrase 2026", "duress passphrase 2026")
    for _ in range(5):
        assert auth.authenticate("incorrect passphrase 2026") is False
    assert delays == [1.0]


def test_normal_and_duress_credentials_have_identical_public_result(enrolled_auth):
    normal_result = enrolled_auth.authenticate("normal passphrase 2026")
    duress_result = enrolled_auth.authenticate("duress passphrase 2026")
    assert type(normal_result) is bool
    assert type(duress_result) is bool
    assert normal_result is duress_result is True


def test_credential_file_contains_only_hashes_and_wrapped_key(enrolled_auth):
    import json

    raw = secure_read(enrolled_auth.storage_path)
    record = json.loads(raw)
    assert b"normal passphrase 2026" not in raw
    assert b"duress passphrase 2026" not in raw
    assert record["normal_hash"].startswith("$argon2id$")
    assert record["duress_hash"].startswith("$argon2id$")
    assert record["wrapped_key"] is not None


def test_duress_authentication_bypasses_invalid_attempt_backoff(auth_factory):
    now = [1000.0]
    delays = []
    auth = auth_factory(clock=lambda: now[0], sleeper=delays.append)
    auth.setup("normal passphrase 2026", "duress passphrase 2026")
    for _ in range(5):
        auth.authenticate("incorrect passphrase 2026")
    assert delays == [1.0]
    assert auth.authenticate("duress passphrase 2026") is True
    assert delays == [1.0]

def test_vault_kdf_parameters_are_persisted_and_used_after_reopen(auth_factory):
    auth = auth_factory(kdf_time_cost=1, kdf_memory_cost=1024, kdf_parallelism=1)
    auth.setup("normal passphrase 2026", "duress passphrase 2026")

    record = json.loads(secure_read(auth.storage_path))
    assert record["version"] == 2
    assert record["kdf_time_cost"] == 1
    assert record["kdf_memory_cost"] == 1024
    assert record["kdf_parallelism"] == 1

    reopened = auth_factory(
        path=auth.storage_path,
        kdf_time_cost=3,
        kdf_memory_cost=65_536,
        kdf_parallelism=1,
    )
    assert reopened.unlock_vault_key("normal passphrase 2026") is not None
    assert reopened.change_password(
        "normal passphrase 2026",
        "replacement passphrase 2026",
    ) is True
    assert reopened.unlock_vault_key("replacement passphrase 2026") is not None


def test_legacy_v1_credentials_load_and_upgrade_on_next_write(auth_factory):
    from panicreset.secureio import atomic_write

    auth = auth_factory(kdf_time_cost=3, kdf_memory_cost=65_536, kdf_parallelism=1)
    auth.setup("normal passphrase 2026", "duress passphrase 2026")
    legacy = json.loads(secure_read(auth.storage_path))
    legacy["version"] = 1
    legacy.pop("kdf_time_cost")
    legacy.pop("kdf_memory_cost")
    legacy.pop("kdf_parallelism")
    atomic_write(auth.storage_path, (json.dumps(legacy) + "\n").encode())

    reopened = auth_factory(path=auth.storage_path)
    assert reopened.unlock_vault_key("normal passphrase 2026") is not None
    assert reopened.authenticate("incorrect passphrase 2026") is False

    upgraded = json.loads(secure_read(auth.storage_path))
    assert upgraded["version"] == 2
    assert upgraded["kdf_time_cost"] == 3
    assert upgraded["kdf_memory_cost"] == 65_536
    assert upgraded["kdf_parallelism"] == 1

def test_constructor_rejects_unsafe_kdf_parameters(auth_factory, tmp_path):
    import pytest

    with pytest.raises(ValueError):
        auth_factory(path=tmp_path / "bad.json", kdf_memory_cost=512)
    with pytest.raises(ValueError):
        auth_factory(path=tmp_path / "bad2.json", kdf_time_cost=0)
    with pytest.raises(ValueError):
        auth_factory(path=tmp_path / "bad3.json", kdf_parallelism=9)
