#!/usr/bin/env python3

import argparse
import datetime
import logging
import re
import textwrap
from collections.abc import Iterator
from pathlib import Path

import debian.changelog
import git


class Project:
    def __init__(self, path: Path) -> None:
        self.path = path
        self.repo = git.Repo.init(self.path)
        self.changelog_file = self.path / "debian" / "changelog"
        self.changelog = debian.changelog.Changelog(
            file=self.changelog_file.read_text()
        )

    def get_git_author(self) -> git.Actor:
        reader = self.repo.config_reader()
        name = reader.get_value("user", "name")
        email = reader.get_value("user", "email")
        return git.Actor(str(name), str(email))

    def project_name(self) -> str:
        assert self.changelog.package is not None
        return self.changelog.package

    @staticmethod
    def ensure_indented(lines: list[str]) -> list[str]:
        text = "\n".join(lines)
        text = textwrap.dedent(text)
        text = textwrap.indent(text, "  ")
        return text.splitlines()

    def write(self, version: str, author: git.Actor, changes: list[str]) -> None:
        date = datetime.datetime.now().astimezone()
        self.changelog.new_block(
            package=self.changelog.get_package(),
            version=version,
            distributions="fixme",
            urgency="low",
            changes=["", *self.ensure_indented(changes), ""],
            author=f"{author.name} <{author.email}>",
            date=date.strftime("%a, %d %b %Y %H:%M:%S %z"),
        )
        with self.changelog_file.open("w") as stream:
            self.changelog.write_to_open_file(stream)

    def get_last_tag(self) -> git.Tag:
        last_version = self.changelog.get_version()
        last_tag = self.repo.tag(f"debian/{last_version}")
        if last_tag not in self.repo.tags:
            raise RuntimeError(f"Could not find last tag {last_tag} in repo!")
        return last_tag

    def list_commits(self, old: git.Reference) -> Iterator[git.Commit]:
        yield from self.repo.iter_commits(rev=f"{old}..HEAD", first_parent=True)


def filter_authors(
    authors: set[git.Actor], release_author: git.Actor
) -> set[git.Actor]:
    # Make list of authors unique by name AND email.
    # Could be simplified i guess?
    unique_names = {
        release_author.name,
        "github-actions[bot]",
        "yunohost-bot",
        "weblate",
    }
    unique_emails = {release_author.email, "noreply@github.com"}
    unique_authors = set()
    for author in authors:
        if str(author.name).lower() in unique_names:
            unique_emails.add(str(author.email).lower())
            continue
        if str(author.email).lower() in unique_emails:
            unique_names.add(str(author.name).lower())
            continue
        unique_names.add(str(author.name).lower())
        unique_emails.add(str(author.email).lower())
        unique_authors.add(author)

    return unique_authors


def add_commit(
    name: str, commit: git.Commit
) -> tuple[list[git.Actor], list[str], list[str]]:
    """returns list of authors, list of changes, list of translations"""
    subject = (
        commit.summary
        if isinstance(commit.summary, str)
        else commit.summary.decode(errors="replace")
    )

    authors = [commit.author, commit.committer, *commit.co_authors]
    translations = []
    changes = []

    # First handle translation commits
    if match := re.match(r"^Translated using Weblate \((.*)\)", subject):
        locale = match.group(1)
        translations = [locale]

    elif subject.startswith("Translations update from Weblate"):
        pass

    elif match := re.match(r"^Merge pull request #([0-9]*)", subject):
        pr = match.group(1)
        pr_link = f"[#{pr}](http://github.com/YunoHost/{name}/pull/{pr}"
        # BODY="$(git show -s "$COMMIT" --pretty="%b")"
        body = "some_body"
        changes = [f"- {body} ({pr_link}) "]

    elif match := re.match(r"(.*) #([0-9]*)$", subject):
        title = match.group(1)
        pr = match.group(2)
        pr_link = f"[#{pr}](http://github.com/YunoHost/{name}/pull/{pr}"
        changes = [f"- {title} ({pr_link})"]

    else:
        hexsha = commit.hexsha[:9]
        changes = [f"- {subject} ({hexsha})"]

    return (authors, changes, translations)


def main() -> None:
    parser = argparse.ArgumentParser()
    current = Path(__file__).parent.parent.resolve()
    parser.add_argument(
        "-p",
        "--project",
        type=Path,
        default=current,
        help="Path to the root of the project",
    )
    args = parser.parse_args()

    logging.basicConfig(level=logging.DEBUG)

    all_changes = []
    all_authors: set[git.Actor] = set()
    all_translations: set[str] = set()

    project = Project(args.project)
    name = project.project_name()
    last_tag = project.get_last_tag()
    release_author = project.get_git_author()

    for commit in project.list_commits(last_tag):
        authors, changes, translations = add_commit(name, commit)
        all_authors.update(authors)
        all_changes.extend(changes)
        all_translations.update(translations)

    if all_translations:
        all_changes.append(
            f"- i18n: Translations updated for {', '.join(sorted(all_translations))}"
        )

    all_authors = filter_authors(all_authors, release_author)
    author_names = {str(author.name) for author in all_authors}
    if all_authors:
        all_changes.append("")
        all_changes.append(
            f"Thanks to all contributors <3 ! ({', '.join(sorted(author_names))})"
        )

    project.write("x.y.z", release_author, all_changes)


if __name__ == "__main__":
    main()
