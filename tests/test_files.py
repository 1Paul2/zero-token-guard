"""Which files are for tests or local development, where a weaker option is normal."""

from pathlib import Path

import pytest

from zero_token_guard.detectors.common.files import for_development, inside_project


@pytest.mark.parametrize(
    "name",
    [
        "tests/conftest.py",
        "tests/hazmat/primitives/utils.py",
        "settings/local.py",
        "settings_dev.py",
        "shop/testsettings.py",
        "e2e/login.js",
        "src/login.test.ts",
        "docker-compose.dev.yml",
    ],
)
def test_files_for_development(name):
    assert for_development(Path(name))


@pytest.mark.parametrize(
    "name",
    ["settings.py", "src/latest.py", "devices/app.py", "locale/settings.py", "src/testimonials.js"],
)
def test_words_that_only_contain_the_name(name):
    assert not for_development(Path(name))


def test_class_names():
    assert for_development(Path("config.py"), ["TestingConfig"])
    assert not for_development(Path("config.py"), ["ProductionConfig"])


@pytest.mark.parametrize("mark", [".git/", "pyproject.toml"])
def test_folders_above_the_project_do_not_count(tmp_path, mark):
    project = tmp_path / "dev" / "test-shop"
    project.mkdir(parents=True)
    (project / mark).mkdir() if mark.endswith("/") else (project / mark).touch()
    assert not for_development(project / "settings.py")
    assert for_development(project / "tests" / "settings.py")
    assert inside_project(project / "app" / "main.py") == Path("app/main.py")


def test_file_outside_of_any_project():
    assert inside_project(Path("/nowhere/dev/shop/app.py").absolute()) == Path("shop/app.py")
