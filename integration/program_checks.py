"""The program, CPU and job commands of the CLI against the Python client, on the same emulator."""

import dataclasses
import subprocess
from collections.abc import Callable, Iterable
from typing import Any

from s7commplus import Client

Cli = Callable[..., "subprocess.CompletedProcess[str]"]
Expect = Callable[[bool, str], None]


def row(*fields: Any) -> str:
    def text(field: Any) -> str:
        if field is None:
            return "-"
        if isinstance(field, bool):
            return "yes" if field else "no"
        if isinstance(field, bytes):
            return field.hex() or "-"
        return (
            str(field)
            .replace("\\", "\\\\")
            .replace("\t", "\\t")
            .replace("\n", "\\n")
            .replace("\r", "\\r")
        )

    return "\t".join(text(field) for field in fields)


def fields(found: Any, scale: int = 1) -> list[str]:
    """``NAME VALUE`` of the fields of a dataclass that are not None."""
    return [
        f"{field.name.replace('_', '-')} {round(value * scale)}"
        for field in dataclasses.fields(found)
        if (value := getattr(found, field.name)) is not None
    ]


def alarm_text_rows(alarm_id: int, language: int, text: Any) -> Iterable[str]:
    kinds = [("info", text.info_text), ("alarm", text.alarm_text)]
    kinds += [
        (f"additional{number}", extra)
        for number, extra in enumerate(text.additional_texts, 1)
    ]
    return [row(alarm_id, language, kind, shown) for kind, shown in kinds if shown]


def expected_lines(client: Client) -> dict[tuple[str, ...], list[str]]:
    """What the read-only commands print, from the Python client's answers."""
    lists, one = client.get_text_lists(), client.get_text_lists([1033])
    texts = client.get_alarm_texts()
    memory = client.get_memory_usage()
    structure = client.get_program_structure()
    snapshot = client.take_snapshot(1)
    network = client.get_network_parameters()

    def list_rows(found: Any) -> list[str]:
        return [row("name", name, number) for name, number in found.names.items()] + [
            row(entry.number, entry.language_id, value, text)
            for entry in found.lists
            for value, text in entry.texts.items()
        ]

    return {
        ("languages",): [str(language) for language in client.get_languages()],
        ("text-lists",): list_rows(lists),
        ("text-lists", "1033"): list_rows(one),
        ("alarm-texts",): [
            line
            for language in client.get_languages()
            for alarm_id, by_language in texts.items()
            if language in by_language
            for line in alarm_text_rows(alarm_id, language, by_language[language])
        ],
        ("alarm-classes",): [
            line
            for entry in client.get_alarm_classes()
            for line in [
                row("class", entry.id, entry.name, entry.priority, entry.acknowledge),
                *(
                    row("display-name", entry.id, lcid, text)
                    for lcid, text in entry.display_names.items()
                ),
                *(
                    row("short-name", entry.id, lcid, text)
                    for lcid, text in entry.short_names.items()
                ),
            ]
        ],
        ("limits",): fields(client.get_communication_limits()),
        ("station-name",): [row(client.get_station_name())],
        ("network-parameters",): [
            f"address {network.ip_address}",
            f"mask {network.subnet_mask}",
            f"router {network.router}",
            f"device-name {network.device_name}",
        ],
        ("cycle-time",): fields(client.get_cycle_time(), 1_000_000),
        ("memory-usage",): [
            f"{name} {area.total} {area.used}"
            for name in ("load", "work", "code", "data", "retain")
            if (area := getattr(memory, name)) is not None
        ],
        ("program-structure",): [
            row(
                "block",
                b.relation_id,
                b.block_type,
                b.number,
                b.name,
                b.subtype,
                b.language,
                b.modified,
                "/".join(b.folder),
            )
            for b in structure.blocks
        ]
        + [
            row("tag-table", table.name, table.modified, "/".join(table.folder))
            for table in structure.tag_tables
        ],
        ("tag-details",): [
            row(
                tag["name"],
                tag["retain"],
                tag["accessible"],
                tag["writable"],
                tag["visible"],
            )
            for tag in client.browse()
        ],
        ("snapshot", "1"): [
            f"type-info 0x{snapshot.type_info_rid:X}",
            f"layout-stamp 0x{snapshot.layout_stamp:X}",
            *(
                f"{part} {getattr(snapshot, part).hex() or '-'}"
                for part in ("classic", "retain", "volatile")
            ),
        ],
        ("stored-traces",): [
            row(
                f"0x{t.object_id:X}",
                t.name,
                None,
                None,
                t.sequence_number,
                t.buffer_size,
                t.request,
                t.trigger,
                t.interpretation,
                t.samples,
            )
            for t in client.get_stored_traces(with_results=True)
        ],
        ("traces",): [],
        ("alarm-messages",): [],
    }


PLAIN: dict[tuple[str, ...], list[str]] = {}


def program_checks(cli: Cli, expect: Expect, port: int, sessionkey: bool) -> None:
    if not sessionkey:
        client = Client()
        client.connect("127.0.0.1", port=port)
        try:
            PLAIN.update(expected_lines(client))
        finally:
            client.disconnect()
        for command in (
            "languages",
            "text-lists",
            "alarm-texts",
            "limits",
            "program-structure",
            "stored-traces",
        ):
            expect(
                bool(PLAIN[(command,)]),
                f"the emulator has {command}: {PLAIN[(command,)]!r}",
            )
    for command, lines in PLAIN.items():
        mine = cli(port, *command)
        expect(
            mine.returncode == 0 and mine.stdout.splitlines() == lines,
            f"{' '.join(command)} agrees with s7commplus: {mine.stdout!r} {mine.stderr!r} {lines!r}",
        )
    snapshot_checks(cli, expect, port)
    trace_checks(cli, expect, port)


def snapshot_checks(cli: Cli, expect: Expect, port: int) -> None:
    """Load a snapshot of DB1 after a change, and be refused without the role, the flag or the block's layout."""
    taken = [
        line.split(" ", 1)[1] for line in cli(port, "snapshot", "1").stdout.splitlines()
    ]
    before = cli(port, "read", "1", "0", "16").stdout
    load = ("load-snapshot", "1", *taken)
    role = ("--session-role", "1")
    expect(
        cli(port, "write", "1", "0", "a1a2").returncode == 0,
        "a change after the snapshot",
    )
    changed = cli(port, "read", "1", "0", "16").stdout
    unnamed = cli(port, *load, flags=role)
    expect(
        unnamed.returncode != 0,
        f"no load without --allow-control: {unnamed.stderr[:80]!r}",
    )
    refused = cli(port, *load, "--allow-control")
    expect(
        refused.returncode != 0 and "session role 1" in refused.stderr,
        f"no load without session role 1: {refused.stderr!r}",
    )
    other = cli(
        port,
        "load-snapshot",
        "1",
        taken[0],
        "0x1",
        *taken[2:],
        "--allow-control",
        flags=role,
    )
    expect(
        other.returncode != 0 and cli(port, "read", "1", "0", "16").stdout == changed,
        f"nothing is loaded into a block with another layout: {other.stderr!r}",
    )
    loaded = cli(port, *load, "--allow-control", flags=role)
    expect(
        loaded.returncode == 0 and cli(port, "read", "1", "0", "16").stdout == before,
        f"load-snapshot: {loaded.stderr!r}",
    )
    reset = cli(port, "reset-to-start-values", "1", "--allow-control", flags=role)
    expect(reset.returncode == 0, f"reset-to-start-values: {reset.stderr!r}")
    again = cli(port, *load, "--allow-control", flags=role)
    expect(
        again.returncode == 0 and cli(port, "read", "1", "0", "16").stdout == before,
        f"the values are back: {again.stderr!r}",
    )


def trace_checks(cli: Cli, expect: Expect, port: int) -> None:
    """A trace job from its creation to its deletion, and a block watch."""
    created = cli(
        port, "create-trace", "Motor", "01", "02", "03", "300", "--allow-control"
    )
    expect(
        created.returncode == 0 and created.stdout.startswith("0x"),
        f"create-trace: {created.stdout!r} {created.stderr!r}",
    )
    trace = created.stdout.strip()
    for state in ("off", "on"):
        enabled = cli(port, "enable-trace", trace, state, "--allow-control")
        expect(enabled.returncode == 0, f"enable-trace {state}: {enabled.stderr!r}")
    columns = cli(port, "traces").stdout.rstrip("\n").split("\t")
    expect(
        columns[:4] == [trace, "Motor", "yes", "yes"]
        and columns[5:] == ["300", "yes", "01", "02", "03", "00010203"],
        f"traces lists it with its recording: {columns!r}",
    )
    unknown = cli(port, "delete-trace", "0x1", "--allow-control")
    expect(
        unknown.returncode != 0 and "has no trace" in unknown.stderr,
        f"an unknown trace: {unknown.stderr!r}",
    )
    deleted = cli(port, "delete-trace", trace, "--allow-control")
    expect(
        deleted.returncode == 0 and cli(port, "traces").stdout == "",
        f"delete-trace: {deleted.stderr!r}",
    )
    watch = cli(port, "watch-block", "2", "Watch", "01", "02", "--allow-control")
    expect(
        watch.returncode == 0
        and watch.stdout.splitlines()
        == [f"{n} yes 800000010000000200000000" for n in (1, 2)],
        f"watch-block: {watch.stdout!r} {watch.stderr!r}",
    )
