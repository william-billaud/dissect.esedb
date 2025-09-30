import argparse
import datetime
from collections.abc import Iterator
from pathlib import Path
from typing import BinaryIO

from dissect.util.ts import wintimestamp

from dissect.esedb.c_esedb import RecordValue
from dissect.esedb.esedb import EseDB
from dissect.esedb.table import Table

SKIP_TABLES = [
    "MSysObjects",
    "MSysObjectsShadow",
    "MSysObjids",
    "MSysLocales",
]


class CertLog:
    WIN_DATETIME_FIELDS = (
        "ThisUpdate",
        "NextUpdate",
        "ThisPublish",
        "NextPublish",
        "PropgationComplete",
        "CRLLastPublished",
        "RevokedWhen",
        "SubmittedWhen",
        "ResolvedWhen",
        "RevokedEffectiveWhen",
        "NotAfter",
        "NotBefore",
    )

    def __init__(self, fh: BinaryIO):
        self.esedb = EseDB(fh)

    def get_tables(self) -> list[Table]:
        return self.esedb.tables()

    def get_table_records(self, table_name: str) -> Iterator[dict[str, RecordValue]]:
        try:
            table = self.esedb.table(table_name)
        except KeyError:
            return None

        for record in table.records():
            record_data = {"TableName": table_name}

            for column in table.columns:
                value = record.get(column.name)

                if column.name in self.WIN_DATETIME_FIELDS and value:
                    value = wintimestamp(value)

                record_data[column.name] = value

            yield record_data
        return None


def convert_day_num_to_date(year: int, day_num: int) -> datetime.datetime:
    return datetime.datetime(year, 1, 1, tzinfo=datetime.timezone.utc) + datetime.timedelta(day_num - 1)


def main() -> None:
    parser = argparse.ArgumentParser(description="dissect.esedb Certlog parser")
    parser.add_argument("-t", "--table", default=None, help="Show only content of <table> (case insensitive)")
    parser.add_argument("input", help="Certlog database to read")
    args = parser.parse_args()

    with Path(args.input).open("rb") as fh:
        parser = CertLog(fh)

        for table in parser.get_tables():
            if table.name in SKIP_TABLES:
                continue
            if args.table and table.name.lower() != args.table.lower():
                continue
            for record in parser.get_table_records(table.name):
                print(record)


if __name__ == "__main__":
    main()
