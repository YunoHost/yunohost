#!/usr/bin/env python3
#
# Copyright (c) 2024 YunoHost Contributors
#
# This file is part of YunoHost (see https://yunohost.org)
#
# This program is free software: you can redistribute it and/or modify
# it under the terms of the GNU Affero General Public License as
# published by the Free Software Foundation, either version 3 of the
# License, or (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU Affero General Public License for more details.
#
# You should have received a copy of the GNU Affero General Public License
# along with this program. If not, see <http://www.gnu.org/licenses/>.
#

import json
import os
import subprocess
import time
from logging import getLogger

from moulinette import m18n

from ..app import app_list
from ..service import service_start, service_status, service_stop
from ..tools import Migration
from ..utils.app_utils import _get_app_settings, _get_manifest_of_app, _installed_apps
from ..utils.error import YunohostValidationError
from ..utils.system import (
    aptitude_with_progress_bar,
    free_space_in_directory,
    space_used_by_directory,
)

logger = getLogger("yunohost.migration")


class PostgreSQLMigration(Migration):
    "Migrate DBs between Postgresql versions after migrating to a new Debian version"

    # Provided by calling class
    previous_version: int
    target_version: int

    def run(self):
        environ = os.environ.copy()
        environ["LC_ALL"] = "C"

        ynh_deps_cmd = "grep -A10 'ynh-deps' /var/lib/dpkg/status | grep -E 'Package:|Depends:' | grep -B1 postgresql"
        if (
            subprocess.run(
                ynh_deps_cmd, shell=True, stdout=subprocess.DEVNULL, check=False
            ).returncode
            != 0
        ):
            # In addition, also check that no app declare in his resource postgresql. cf
            # https://github.com/YunoHost/issues/issues/2737
            if not self._has_app_with_psql_resource():
                logger.info("No YunoHost app seem to require postgresql... Skipping!")
                return

        if not self._package_is_installed(f"postgresql-{self.previous_version}"):
            logger.warning(m18n.n("migration_postgresql_previous_not_installed"))
            return

        if not self._package_is_installed(f"postgresql-{self.target_version}"):
            raise YunohostValidationError(
                "migration_postgresql_target_not_installed",
                previous=self.previous_version,
                target=self.target_version,
            )

        # Make sure there's a 15 cluster
        if not self._cluster_is_installed(int(self.previous_version), "main"):
            if self._cluster_is_installed(int(self.target_version), "main"):
                logger.info(
                    f"Migration to version {self.target_version} looks already done, running the post-migrations steps"
                )
                self._run_post_migration(environ)
            else:
                logger.warning(
                    f"It looks like there's no active cluster for postgresql-{self.previous_version}, "
                    "so probably don't need to run this migration."
                )
            return

        self._migrate_cluster(environ)
        self._run_post_migration(environ)

    def _migrate_cluster(self, environ: dict[str, str]):
        used_space = space_used_by_directory(
            f"/var/lib/postgresql/{self.previous_version}", follow_symlinks=False
        )
        free_space = free_space_in_directory("/var/lib/postgresql")
        if used_space >= free_space:
            raise YunohostValidationError(
                "migration_not_enough_space", path="/var/lib/postgresql/"
            )

        subprocess.check_call(["systemctl", "stop", "postgresql"])
        time.sleep(3)

        if self._cluster_is_installed(self.target_version, "main"):
            logger.warning(
                f"PostgreSQL cluster {self.target_version}-main already exists. Renaming to {self.target_version}-renamed."
            )
            subprocess.check_call(
                ["pg_renamecluster", str(self.target_version), "main", "renamed"],
                env=environ,
            )

        # Install new psql extension
        psql_extensions = [
            f"postgresql-{self.previous_version}-postgis-3",
            f"postgresql-{self.previous_version}-pgvector",
        ]
        psql_extensions_to_install = [
            ext.replace(f"-{self.previous_version}-", f"-{self.target_version}-")
            for ext in psql_extensions
            if self._package_is_installed(ext)
        ]
        psql_extensions_to_install_str = str.join(" ", psql_extensions_to_install)
        if psql_extensions_to_install_str:
            aptitude_with_progress_bar("update")

            logger.info(
                f"Installing the new postgresql extensions: {psql_extensions_to_install_str}"
            )
            aptitude_with_progress_bar(
                "install -y -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold "
                + psql_extensions_to_install_str
            )

        logger.info("Upgrading cluster...")
        cmd = [
            "pg_upgradecluster",
            "-m",
            "upgrade",
            str(self.previous_version),
            "main",
            "-v",
            str(self.target_version),
        ]
        subprocess.check_call(cmd, env=environ)

        logger.info("Dropping old cluster...")
        cmd = ["pg_dropcluster", "--stop", str(self.previous_version), "main"]
        subprocess.check_call(cmd, env=environ)

        # Fix possibly borked postgresql default config when Immich is installed
        subprocess.check_call(
            [
                "sed",
                "-i",
                r"/^\* \* 15 main postgres$/d",
                "/etc/postgresql-common/user_clusters",
            ]
        )

        subprocess.check_call(["systemctl", "start", "postgresql"])

    def _run_post_migration(self, environ: dict[str, str]):
        return PostClusterMigrationOperator(environ).run()

    def _has_app_with_psql_resource(self) -> bool:
        for app_info in app_list()["apps"]:
            app_manifest = _get_manifest_of_app(app_info["id"])
            if (
                app_manifest.get("resources", {}).get("database", {}).get("type", None)
                == "postgresql"
            ):
                return True
        return False

    def _package_is_installed(self, package_name):
        return (
            subprocess.run(
                ["dpkg-query", "--no-pager", "-l", package_name],
                check=False,
                stdout=subprocess.DEVNULL,
            ).returncode
            == 0
        )

    def _cluster_is_installed(self, version: int, name: str) -> bool:
        clusters_info = json.loads(subprocess.check_output(["pg_lsclusters", "--json"]))
        clusters = [
            [int(cluster["version"]), cluster["cluster"]] for cluster in clusters_info
        ]
        return [version, name] in clusters

class PostClusterMigrationOperator():
    def __init__(self, environ: dict[str, str]) -> None:
        self.environ = environ

    def run(self):
        databases = self._get_databases()
        app_services_to_restart = self._get_services_to_restart(databases)
        try:
            logger.info("Stopping the apps using Postgresql")
            # Stop the services before restarting to avoid deadlocks with databases.
            # See: https://github.com/YunoHost/issues/issues/2944
            service_stop(app_services_to_restart)

            logger.warning(m18n.n("migration_postgresql_reindexing_databases"))
            for database in databases:
                # See https://www.postgresql.org/docs/17/sql-altercollation.html#SQL-ALTERCOLLATION-NOTES
                self._run_psql(database, f'REINDEX DATABASE "{database}";')
                self._run_psql(database, f'ALTER DATABASE "{database}" REFRESH COLLATION VERSION;')
        finally:
            logger.info("Restarting the apps using Postgresql")
            service_start(app_services_to_restart)

    def _get_databases(self):
        cmd = self._build_psql_cmd(
            database="postgres",
            command="SELECT datname FROM pg_database WHERE datistemplate = false OR datname = 'template1';",
            psql_extra_options=[ "--tuples-only", "--no-align" ]
        )
        out = subprocess.check_output(cmd, env=self.environ, text=True)

        return [stripped_line for line in out.splitlines() if (stripped_line := line.strip())]

    def _build_psql_cmd(self, database: str, command: str, psql_extra_options: list[str] = []):
        return [
            "sudo",
            "-u",
            "postgres",
            "psql",
            *psql_extra_options,
            "--dbname",
            database,
            "--command",
            command,
        ]

    def _run_psql(self, database: str, command: str):
        cmd = self._build_psql_cmd(database, command)
        subprocess.check_call(cmd, env=self.environ)

    def _get_services_to_restart(self, databases: list[str]) -> list[str]:
        services_by_users = self._get_services_by_user()
        apps = self.get_apps_for_databases(databases)
        services = [
            user_service
            for user, user_services in services_by_users.items()
            if user in apps # Most apps run systemd services with `User=__APP__`, rely on this.
            for user_service in user_services
        ]

        if not services:
            return []

        # Now ensure these apps are running. Use the service_status function for that.
        return [
            str(service)
            for service, info in service_status(services, force_return_list=True).items()
            if info and info["status"] == "running"
        ]

    def get_apps_for_databases(self, databases: list[str]) -> set[str]:
        apps: set[str] = set()

        for app in _installed_apps():
            settings = _get_app_settings(app)
            if settings.get("db_name", None) in databases:
                # check that the app uses postgresql
                app_manifest = _get_manifest_of_app(app)
                if (
                    app_manifest.get("resources", {}).get("database", {}).get("type", None)
                    == "postgresql"
                ):
                    apps.add(app)
        return apps

    def _get_services_by_user(self):
        cmd = [
            "systemctl",
            "show",
            "--property=User,Id",
            "--value",
            "*"
        ]
        out = subprocess.check_output(cmd, text=True, universal_newlines=True)

        services_by_users: dict[str, list[str]] = {}
        for service_info in out.split("\n\n"):
            parts = [stripped_part for part in service_info.split("\n") if (stripped_part := part.strip())]

            if len(parts) != 2:
                continue

            user, service_id = parts

            service_id = service_id.replace(".service", "")

            if not service_id: # Can this happen?
                continue

            services_by_users.setdefault(user, [])
            services_by_users[user].append(service_id)

        return services_by_users
