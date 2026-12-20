"""Project management: independent research projects with separate traffic."""

from __future__ import annotations

from pathlib import Path

from argus.storage.repository import ProjectInfo, Repository


class ProjectManager:
    def __init__(self, repo: Repository) -> None:
        self.repo = repo

    def list(self) -> list[ProjectInfo]:
        return self.repo.list_projects()

    def create(
        self, name: str, notes: str = "", activate: bool = True,
        scope_hosts: list[str] | None = None, extra_headers: dict[str, str] | None = None,
    ) -> int:
        pid = self.repo.create_project(name, notes, scope_hosts=scope_hosts, extra_headers=extra_headers)
        if activate:
            self.repo.set_active_project(name)
        return pid

    def use(self, name: str) -> int:
        return self.repo.set_active_project(name)

    def delete(self, name: str) -> int:
        return self.repo.delete_project(name)

    def backup(self, dest: Path, include_bodies: bool = False) -> Path:
        return self.repo.backup(dest, include_bodies)
