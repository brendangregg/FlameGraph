"""Tests for myflames.alter_algorithm: one case per rule, each with the
server source it follows, the live recordings from MySQL 8.4 and MariaDB 11.4
(test/fixtures/alter_algorithm, scripts/record-alter-algorithm-fixtures.py),
the version and fact gates, and the editor's ALTER review payload.

Source locations: M = mysql-server 9.7 (trunk), Ma = mariadb-server 13.0
(trunk). handler0alter.cc is storage/innobase/handler/handler0alter.cc.
"""
import json
import os
import threading
import unittest

from myflames import alter_algorithm as aa
from myflames import editor_session as ed
from myflames.connector import ConnectorError

HERE = os.path.dirname(os.path.abspath(__file__))
FIXTURES = os.path.join(HERE, "fixtures", "alter_algorithm")

MYSQL_BASE = """CREATE TABLE `t1` (
  `id` int NOT NULL AUTO_INCREMENT,
  `a` int DEFAULT NULL,
  `b` varchar(50) NOT NULL DEFAULT '',
  `c` varchar(10) CHARACTER SET latin1 COLLATE latin1_swedish_ci DEFAULT NULL,
  `d` varchar(60) DEFAULT NULL,
  `e` enum('x','y') DEFAULT NULL,
  `s` set('p','q') DEFAULT NULL,
  `n` int NOT NULL DEFAULT '0',
  `ts` datetime DEFAULT NULL,
  `u` varchar(20) CHARACTER SET utf8mb3 COLLATE utf8mb3_general_ci DEFAULT NULL,
  `ch` char(4) DEFAULT NULL,
  `tx` text,
  `dm` decimal(10,2) DEFAULT NULL,
  PRIMARY KEY (`id`),
  KEY `ka` (`a`),
  KEY `kb` (`b`)
) ENGINE=InnoDB AUTO_INCREMENT=101 DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci"""

MARIADB_BASE = """CREATE TABLE `t1` (
  `id` int(11) NOT NULL AUTO_INCREMENT,
  `a` int(11) DEFAULT NULL,
  `b` varchar(50) NOT NULL DEFAULT '',
  `c` varchar(10) CHARACTER SET latin1 COLLATE latin1_swedish_ci DEFAULT NULL,
  `d` varchar(60) DEFAULT NULL,
  `e` enum('x','y') DEFAULT NULL,
  `s` set('p','q') DEFAULT NULL,
  `n` int(11) NOT NULL DEFAULT 0,
  `ts` datetime DEFAULT NULL,
  `u` varchar(20) CHARACTER SET utf8mb3 COLLATE utf8mb3_general_ci DEFAULT NULL,
  `ch` char(4) DEFAULT NULL,
  `tx` text DEFAULT NULL,
  `dm` decimal(10,2) DEFAULT NULL,
  PRIMARY KEY (`id`),
  KEY `ka` (`a`),
  KEY `kb` (`b`)
) ENGINE=InnoDB AUTO_INCREMENT=101 DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_uca1400_ai_ci"""

SMALL = {
    "mysql": "CREATE TABLE `t1` (\n  `k` int NOT NULL,\n  `v` int DEFAULT NULL,\n  `w` varchar(20) DEFAULT NULL%s\n"
             ") ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_ai_ci",
    "mariadb": "CREATE TABLE `t1` (\n  `k` int(11) NOT NULL,\n  `v` int(11) DEFAULT NULL,\n  `w` varchar(20) DEFAULT "
               "NULL%s\n) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_uca1400_ai_ci",
}

VERSIONS = {"mysql": "8.4.11", "mariadb": "11.4.13-MariaDB-ubu2404-log"}
FACTS = {
    "mysql": {"foreign_key_checks": True, "innodb_page_size": 16384, "old_alter_table": False,
              "sql_mode": "ONLY_FULL_GROUP_BY,STRICT_TRANS_TABLES,NO_ZERO_IN_DATE,NO_ZERO_DATE,"
                          "ERROR_FOR_DIVISION_BY_ZERO,NO_ENGINE_SUBSTITUTION",
              "total_row_versions": 0, "fts_doc_id_index": False, "referenced_columns": []},
    "mariadb": {"foreign_key_checks": True, "innodb_page_size": 16384, "innodb_strict_mode": True,
                "sql_mode": "STRICT_TRANS_TABLES,ERROR_FOR_DIVISION_BY_ZERO,NO_AUTO_CREATE_USER,"
                            "NO_ENGINE_SUBSTITUTION",
                "innodb_instant_alter_column_allowed": "add_drop_reorder", "old_mode": "UTF8_IS_UTF8MB3",
                "innodb_file_per_table": True, "alter_algorithm": "DEFAULT", "fts_doc_id_index": False,
                "system_tablespace": False, "referenced_columns": [],
                "default_collations": {"utf8mb4": "utf8mb4_uca1400_ai_ci", "utf8mb3": "utf8mb3_uca1400_ai_ci",
                                       "latin1": "latin1_swedish_ci"}},
}
BOTH = ("mysql", "mariadb")


def table(engine, columns=(), keys=(), options=""):
    """The base table of the live recordings, with more columns, keys or
    table options, in the engine's SHOW CREATE TABLE spelling."""
    text = MYSQL_BASE if engine == "mysql" else MARIADB_BASE
    if columns:
        text = text.replace("  PRIMARY KEY (`id`),", "".join("  %s,\n" % c for c in columns) +
                            "  PRIMARY KEY (`id`),")
    if keys:
        text = text.replace("  KEY `kb` (`b`)\n", "  KEY `kb` (`b`),\n" + ",\n".join("  " + k for k in keys) + "\n")
    if options:
        text += " " + options
    return text


def small(engine, extra=""):
    return SMALL[engine] % extra


def predict(engine, clauses, ddl=None, facts=None, version=None, merge=True):
    all_facts = dict(FACTS[engine]) if merge else {}
    all_facts.update(facts or {})
    return aa.predict("ALTER TABLE t1 " + clauses, ddl or table(engine), engine, version or VERSIONS[engine],
                      all_facts)


def outcome(result):
    return result["algorithm"], result["rebuild"], result["concurrent_dml"]


INSTANT = ("INSTANT", False, True)
INPLACE = ("INPLACE", False, True)
INPLACE_LOCKED = ("INPLACE", False, False)
REBUILD = ("INPLACE", True, True)
REBUILD_LOCKED = ("INPLACE", True, False)
COPY = ("COPY", True, False)
COPY_ONLINE = ("COPY", True, True)  # MariaDB 11.2+ online ALGORITHM=COPY


class RuleTests(unittest.TestCase):
    def check(self, engine, clauses, expected, **kwargs):
        result = predict(engine, clauses, **kwargs)
        self.assertTrue(result["predicted"], "%s: %s" % (clauses, result["reason"]))
        self.assertEqual(outcome(result), expected, "%s %s: %s" % (engine, clauses, result["reason"]))
        self.assertTrue(result["reason"])
        self.assertTrue(result["source"])
        return result

    def test_add_column_is_instant_at_any_position(self):
        # M handler0alter.cc:157-165 INNOBASE_INSTANT_ALLOWED (ADD_STORED_BASE_COLUMN,
        # ALTER_STORED_COLUMN_ORDER since mysql-8.0.29), :829 innobase_support_instant.
        # Ma handler0alter.cc:1693 instant_alter_column_possible (add_drop_reorder).
        for engine in BOTH:
            for clause in ("ADD COLUMN x INT NULL", "ADD COLUMN x INT NULL FIRST", "ADD COLUMN x INT NULL AFTER a",
                           "ADD COLUMN x INT NOT NULL DEFAULT 7", "ADD COLUMN x VARCHAR(20) NOT NULL",
                           "ADD COLUMN x TIMESTAMP NULL DEFAULT CURRENT_TIMESTAMP",
                           "ADD COLUMN x INT NULL, ADD COLUMN y VARCHAR(10) NULL",
                           "ADD COLUMN (x INT, y INT)"):
                with self.subTest(engine=engine, clause=clause):
                    result = self.check(engine, clause, INSTANT)
                    self.assertIn("instant", result["reason"].lower())

    def test_mysql_instant_add_needs_innodb_facts(self):
        # A hidden FTS_DOC_ID (DICT_TF2_FTS_HAS_DOC_ID, dict0dict.ic:1248) or a used-up
        # row version budget (handler0alter.cc:1073-1083) is not in SHOW CREATE TABLE.
        result = predict("mysql", "ADD COLUMN x INT", facts={"total_row_versions": None, "fts_doc_id_index": None})
        self.assertFalse(result["predicted"])
        self.assertEqual(result["needs"], ["fts_doc_id_index", "total_row_versions"])
        self.assertIsNone(result["clauses"][0]["algorithm"])
        self.assertIn("PROCESS", result["reason"])

    def test_mysql_row_version_budget_by_version(self):
        # storage/innobase/include/rem0types.h:46 MAX_ROW_VERSION: 64 at mysql-8.4.0 and
        # mysql-9.0.0, 255 from mysql-9.1.0. When used up, INPLACE (handler0alter.cc:1073-1083).
        self.check("mysql", "ADD COLUMN x INT", INSTANT, facts={"total_row_versions": 63})
        result = self.check("mysql", "ADD COLUMN x INT", REBUILD, facts={"total_row_versions": 64})
        self.assertIn("row versions", result["reason"])
        self.check("mysql", "ADD COLUMN x INT", REBUILD, facts={"total_row_versions": 64}, version="9.0.1")
        self.check("mysql", "ADD COLUMN x INT", INSTANT, facts={"total_row_versions": 64}, version="9.1.0")
        self.check("mysql", "ADD COLUMN x INT", REBUILD, facts={"total_row_versions": 255}, version="9.7.0")

    def test_mysql_empty_table_note_by_version(self):
        # handler0alter.cc:1058-1063 "No records: prefer INPLACE" (mysql-8.4.4, mysql-9.2.0).
        note = "If the table has no rows"
        self.assertTrue(any(note in n for n in predict("mysql", "ADD COLUMN x INT")["notes"]))
        self.assertFalse(any(note in n for n in predict("mysql", "ADD COLUMN x INT", version="8.4.3")["notes"]))
        self.assertFalse(any(note in n for n in predict("mysql", "ADD COLUMN x INT", version="9.1.0")["notes"]))

    def test_add_column_expression_default(self):
        # M sql/sql_table.cc:13270-13281: a column with an expression DEFAULT is
        # ADD_STORED_GENERATED_COLUMN, which InnoDB cannot add in place (handler0alter.cc:1006).
        for clause in ("ADD COLUMN x INT DEFAULT (1 + 1)", "ADD COLUMN x INT DEFAULT (FLOOR(RAND() * 10))"):
            self.check("mysql", clause, COPY)
        # Ma handler0alter.cc:1999 is_non_const_value: constants, RAND (VCOL_SESSION_FUNC) and
        # NOW (VCOL_TIME_FUNC) are instant; a column reference or UUID() is not.
        self.check("mariadb", "ADD COLUMN x INT DEFAULT (1 + 1)", INSTANT)
        self.check("mariadb", "ADD COLUMN x INT DEFAULT (FLOOR(RAND() * 10))", INSTANT)
        self.check("mariadb", "ADD COLUMN x INT DEFAULT (n + 1)", COPY_ONLINE)
        self.check("mariadb", "ADD COLUMN x VARCHAR(36) DEFAULT (UUID())", COPY_ONLINE)
        unknown = predict("mariadb", "ADD COLUMN x INT DEFAULT (some_function(1))")
        self.assertFalse(unknown["predicted"])
        self.assertIn("constant", unknown["reason"])

    def test_generated_columns(self):
        # M handler0alter.cc:829 VIRTUAL_ADD_DROP_ONLY; sql_table.cc:13270 ADD_STORED_GENERATED_COLUMN.
        # Ma sql_table.cc:7336-7349; handler0alter.cc:148 INNOBASE_ALTER_INSTANT.
        for engine in BOTH:
            self.check(engine, "ADD COLUMN v INT AS (a + 1) VIRTUAL", INSTANT)
        self.check("mysql", "ADD COLUMN v INT AS (a + 1) STORED", COPY)
        self.check("mariadb", "ADD COLUMN v INT AS (a + 1) PERSISTENT", COPY_ONLINE)
        # An index on the new virtual column needs a shared lock (M :1258-1272, Ma :2542-2560).
        for engine in BOTH:
            self.check(engine, "ADD COLUMN v INT AS (a + 1) VIRTUAL, ADD INDEX kv (v)", INPLACE_LOCKED)
        # A new virtual column before an existing one changes their order (check_v_col_in_order).
        ddl_v = {e: table(e, ["`v` int GENERATED ALWAYS AS ((`n` + 1)) VIRTUAL" if e == "mysql" else
                               "`v` int(11) GENERATED ALWAYS AS (`n` + 1) VIRTUAL"]) for e in BOTH}
        self.check("mysql", "ADD COLUMN v2 INT AS (n + 2) VIRTUAL AFTER a", COPY, ddl=ddl_v["mysql"])
        self.check("mariadb", "ADD COLUMN v2 INT AS (n + 2) VIRTUAL AFTER a", COPY_ONLINE, ddl=ddl_v["mariadb"])
        # Ma sql_table.cc:7286-7291 compares a virtual column's position among all columns, so a
        # stored column added FIRST moves it; MySQL counts virtual columns among themselves.
        self.check("mysql", "ADD COLUMN x INT FIRST", INSTANT, ddl=ddl_v["mysql"])
        self.check("mariadb", "ADD COLUMN x INT FIRST", COPY_ONLINE, ddl=ddl_v["mariadb"])
        # Ma handler0alter.cc:2686-2717: ADD_STORED_BASE_COLUMN is not filtered (#if 0, MDEV-17468).
        self.check("mysql", "ADD COLUMN v INT AS (a + 1) VIRTUAL, ADD COLUMN x INT", INSTANT)
        self.check("mariadb", "ADD COLUMN v INT AS (a + 1) VIRTUAL, ADD COLUMN x INT", COPY_ONLINE)

    def test_column_and_index_together_rebuild(self):
        # M: ADD_INDEX is outside INNOBASE_INSTANT_ALLOWED, so ADD_STORED_BASE_COLUMN takes the
        # INNOBASE_ALTER_REBUILD path. Ma handler0alter.cc:1917-1940 disallows instant ADD with ADD INDEX.
        for engine in BOTH:
            result = self.check(engine, "ADD COLUMN x INT NULL, ADD INDEX kd (d)", REBUILD)
            self.assertTrue(any("Together these clauses" in n for n in result["notes"]))
            self.assertEqual([c["algorithm"] for c in result["clauses"]], ["INSTANT", "INPLACE"])
            result = self.check(engine, "ADD COLUMN x INT NULL, ADD INDEX kx (x)", REBUILD)
            self.assertIn("Together with ADD COLUMN x INT NULL", result["clauses"][1]["reason"])
        # Ma: an instant ADD with a DROP INDEX stays NOCOPY (supports_instant, :2849-2866).
        self.check("mysql", "ADD COLUMN x INT NULL, DROP INDEX ka", REBUILD)
        self.check("mariadb", "ADD COLUMN x INT NULL, DROP INDEX ka", INPLACE)

    def test_drop_column(self):
        # M INNOBASE_INSTANT_ALLOWED DROP_STORED_COLUMN (mysql-8.0.29+); Ma instant DROP (10.4+).
        for engine in BOTH:
            self.check(engine, "DROP COLUMN n", INSTANT)
            self.check(engine, "ADD COLUMN x INT NULL, DROP COLUMN n", INSTANT)
        # Dropping an indexed column also drops or changes the index (DROP_INDEX).
        self.check("mysql", "DROP COLUMN a", REBUILD)
        self.check("mariadb", "DROP COLUMN a", INPLACE)
        # Ma handler0alter.cc:1711-1721 (MDEV-17468): a table with an indexed virtual column.
        ddl = table("mariadb", ["`v` int(11) GENERATED ALWAYS AS (`n` + 1) VIRTUAL"], ["KEY `kv` (`v`)"])
        self.check("mariadb", "DROP COLUMN ts", COPY_ONLINE, ddl=ddl)
        ddl = table("mysql", ["`v` int GENERATED ALWAYS AS ((`n` + 1)) VIRTUAL"], ["KEY `kv` (`v`)"])
        self.check("mysql", "DROP COLUMN ts", INSTANT, ddl=ddl)

    def test_rename_column(self):
        # M handler0alter.cc:829 COLUMN_RENAME_ONLY; Ma INNOBASE_ALTER_INSTANT ALTER_COLUMN_NAME.
        for engine in BOTH:
            self.check(engine, "RENAME COLUMN n TO n2", INSTANT)
            self.check(engine, "CHANGE COLUMN n n2 INT NOT NULL DEFAULT 0", INSTANT)
        # M handler0alter.cc:784-817 ok_to_rename_column: referenced by another table's FK.
        result = self.check("mysql", "RENAME COLUMN id TO id2", INPLACE, facts={"referenced_columns": ["id"]})
        self.assertIn("foreign key", result["reason"])
        self.check("mariadb", "RENAME COLUMN id TO id2", INSTANT, facts={"referenced_columns": ["id"]})
        unknown = predict("mysql", "RENAME COLUMN id TO id2", facts={"referenced_columns": None})
        self.assertFalse(unknown["predicted"])
        self.assertEqual(unknown["needs"], ["referenced_columns"])

    def test_column_type_changes_copy(self):
        # M sql/field.cc:8685 Field_num::is_equal, :3349 decimal, :6151 Field_str, :7474 Field_blob;
        # Ma sql/field.cc:10010, :3899, :7622, :9444 and can_convert_nocopy (ha_innodb.cc:20941).
        for clause in ("MODIFY COLUMN n BIGINT NOT NULL DEFAULT 0", "MODIFY COLUMN n INT UNSIGNED NOT NULL DEFAULT 0",
                       "MODIFY COLUMN dm DECIMAL(12,2) NULL", "MODIFY COLUMN ch CHAR(8) NULL",
                       "MODIFY COLUMN tx MEDIUMTEXT NULL", "MODIFY COLUMN d TEXT NULL"):
            with self.subTest(clause=clause):
                result = self.check("mysql", clause, COPY)
                self.assertIn("column", result["reason"])
                self.check("mariadb", clause, COPY_ONLINE)

    def test_varchar_length_and_the_length_prefix(self):
        # M sql/field.cc:157 length_prevents_inplace: below 256 bytes to 256 or more is a type change;
        # otherwise ALTER_COLUMN_EQUAL_PACK_LENGTH (INNOBASE_ALTER_NOREBUILD).
        # utf8mb4: VARCHAR(60) = 240 bytes, (63) = 252, (64) = 256.
        result = self.check("mysql", "MODIFY COLUMN d VARCHAR(63) NULL", INPLACE)
        self.assertIn("240 to 252 bytes", result["reason"])
        result = self.check("mysql", "MODIFY COLUMN d VARCHAR(64) NULL", COPY)
        self.assertIn("240 to 256 bytes", result["reason"])
        self.check("mysql", "MODIFY COLUMN c VARCHAR(300) CHARACTER SET latin1 NULL", COPY)
        self.check("mysql", "MODIFY COLUMN b VARCHAR(60) NOT NULL DEFAULT ''", INPLACE)  # indexed
        # Ma ha_innodb.cc:20837 supports_enlarging: a column of at most 127 bytes may grow past 255
        # (its length always fits one byte); 128-255 bytes may not.
        self.check("mariadb", "MODIFY COLUMN d VARCHAR(63) NULL", INSTANT)
        self.check("mariadb", "MODIFY COLUMN d VARCHAR(64) NULL", COPY_ONLINE)
        self.check("mariadb", "MODIFY COLUMN c VARCHAR(300) CHARACTER SET latin1 NULL", INSTANT)
        self.check("mariadb", "MODIFY COLUMN b VARCHAR(60) NOT NULL DEFAULT ''", INSTANT)
        # A prefix index on the column keeps its length.
        self.check("mysql", "MODIFY COLUMN d VARCHAR(63) NULL", INPLACE, ddl=table("mysql", keys=["KEY `kp` (`d`(10))"]))
        self.check("mariadb", "MODIFY COLUMN d VARCHAR(63) NULL", INSTANT,
                   ddl=table("mariadb", keys=["KEY `kp` (`d`(10))"]))
        # Shrinking always copies.
        self.check("mysql", "MODIFY COLUMN d VARCHAR(30) NULL", COPY)
        self.check("mariadb", "MODIFY COLUMN d VARCHAR(30) NULL", COPY_ONLINE)

    def test_character_sets_and_collations(self):
        # M sql/field.cc:214 charset_prevents_inplace allows utf8mb3 to utf8mb4 only; a collation change
        # of an indexed column is ALTER_STORED_COLUMN_TYPE (sql_table.cc:13128-13148).
        self.check("mysql", "MODIFY COLUMN u VARCHAR(20) CHARACTER SET utf8mb4 NULL", INPLACE)
        self.check("mysql", "MODIFY COLUMN c VARCHAR(10) CHARACTER SET utf8mb4 NULL", COPY)
        self.check("mysql", "MODIFY COLUMN d VARCHAR(60) COLLATE utf8mb4_bin NULL", INPLACE)
        self.check("mysql", "MODIFY COLUMN b VARCHAR(50) COLLATE utf8mb4_bin NOT NULL DEFAULT ''", COPY)
        # Ma sql_type.cc:9775 encoding_allows_reinterpret_as; ha_innodb.cc:20963 compare_key_parts
        # rebuilds an index whose collation changes.
        self.check("mariadb", "MODIFY COLUMN u VARCHAR(20) CHARACTER SET utf8mb4 COLLATE utf8mb4_general_ci NULL",
                   INSTANT)
        self.check("mariadb", "MODIFY COLUMN c VARCHAR(10) CHARACTER SET utf8mb4 NULL", COPY_ONLINE)
        self.check("mariadb", "MODIFY COLUMN d VARCHAR(60) COLLATE utf8mb4_bin NULL", INSTANT)
        self.check("mariadb", "MODIFY COLUMN b VARCHAR(50) COLLATE utf8mb4_bin NOT NULL DEFAULT ''", INPLACE)
        # MariaDB picks the collation of a bare CHARACTER SET from character_set_collations.
        unknown = predict("mariadb", "MODIFY COLUMN u VARCHAR(20) CHARACTER SET utf8mb4 NULL",
                          facts={"default_collations": None})
        self.assertFalse(unknown["predicted"])
        self.assertEqual(unknown["needs"], ["default_collations"])

    def test_null_and_not_null(self):
        # M INNOBASE_ALTER_REBUILD ALTER_COLUMN_(NOT_)NULLABLE; handler0alter.cc:1110-1120 needs a
        # strict sql_mode for NOT NULL. Ma INNOBASE_DEFAULTS; :1945-1955 instant NULL only REDUNDANT.
        for engine in BOTH:
            self.check(engine, "MODIFY COLUMN a INT NOT NULL", REBUILD)
            self.check(engine, "MODIFY COLUMN n INT NULL DEFAULT 0", REBUILD)
        self.check("mysql", "MODIFY COLUMN a INT NOT NULL", COPY, facts={"sql_mode": "NO_ENGINE_SUBSTITUTION"})
        self.check("mysql", "MODIFY COLUMN n INT NULL DEFAULT 0", REBUILD,
                   ddl=table("mysql", options="ROW_FORMAT=REDUNDANT"))
        self.check("mariadb", "MODIFY COLUMN n INT NULL DEFAULT 0", INSTANT,
                   ddl=table("mariadb", options="ROW_FORMAT=REDUNDANT"))
        # NULL on a column of the clustering unique key (M :1132-1149, Ma :2376-2393).
        self.check("mysql", "MODIFY COLUMN k INT NULL", COPY, ddl=small("mysql", ",\n  UNIQUE KEY `uk` (`k`)"))
        self.check("mariadb", "MODIFY COLUMN k INT NULL", COPY_ONLINE,
                   ddl=small("mariadb", ",\n  UNIQUE KEY `uk` (`k`)"))

    def test_defaults_and_comments(self):
        # M INNOBASE_INPLACE_IGNORE ALTER_COLUMN_DEFAULT; Ma the same set (handler0alter.cc:109).
        for engine in BOTH:
            self.check(engine, "ALTER COLUMN n SET DEFAULT 5", INSTANT)
            self.check(engine, "ALTER COLUMN b DROP DEFAULT", INSTANT)
            self.check(engine, "MODIFY COLUMN n INT NOT NULL DEFAULT 0", INSTANT)
            self.check(engine, "MODIFY COLUMN n INT NOT NULL DEFAULT 0 COMMENT 'count'", INSTANT)

    def test_enum_and_set(self):
        # M sql/field.cc:8570 Field_enum::is_equal; Ma sql/field.cc:9941: members appended at the end
        # with the same storage size change only metadata.
        for engine in BOTH:
            self.check(engine, "MODIFY COLUMN e ENUM('x','y','z') NULL", INSTANT)
            self.check(engine, "MODIFY COLUMN s SET('p','q','r') NULL", INSTANT)
        self.check("mysql", "MODIFY COLUMN e ENUM('x','z','y') NULL", COPY)
        # SET of 9 members needs 2 bytes instead of 1 (sql/field.h get_set_pack_length).
        self.check("mysql", "MODIFY COLUMN s SET('p','q','m3','m4','m5','m6','m7','m8','m9') NULL", COPY)
        self.check("mariadb", "MODIFY COLUMN e ENUM('x','z','y') NULL", COPY_ONLINE)

    def test_indexes(self):
        # M INNOBASE_ONLINE_CREATE / INNOBASE_ALTER_NOREBUILD; RENAME_INDEX and index visibility are
        # not in INNOBASE_INSTANT_ALLOWED (sql_table.cc:13397 for RENAME INDEX, :13412-13424 for visibility).
        # Ma: ALTER_RENAME_INDEX and ALTER_INDEX_IGNORABILITY are instant.
        for engine in BOTH:
            self.check(engine, "ADD INDEX kd (d)", INPLACE)
            self.check(engine, "ADD UNIQUE INDEX ku (n, id)", INPLACE)
            self.check(engine, "ADD INDEX kt (tx(10))", INPLACE)
            self.check(engine, "DROP INDEX ka", INPLACE)
            self.check(engine, "DROP INDEX ka, ADD INDEX ka (a, n)", INPLACE)
        self.check("mysql", "RENAME INDEX ka TO ka2", INPLACE)
        self.check("mysql", "ALTER INDEX ka INVISIBLE", INPLACE)
        self.check("mariadb", "RENAME INDEX ka TO ka2", INSTANT)
        self.check("mariadb", "ALTER INDEX ka IGNORED", INSTANT)

    def test_fulltext(self):
        # M handler0alter.cc:1349-1366 FULLTEXT needs a lock; :5965-5980 the first adds FTS_DOC_ID
        # (rebuild); :4506-4509 refuses two at once. Ma :2766-2828.
        for engine in BOTH:
            result = self.check(engine, "ADD FULLTEXT INDEX ft (d)", REBUILD_LOCKED)
            self.assertIn("FTS_DOC_ID", result["reason"])
            unknown = predict(engine, "ADD FULLTEXT INDEX ft (d)", facts={"fts_doc_id_index": None})
            self.assertFalse(unknown["predicted"])
            self.assertIn("fts_doc_id_index", unknown["needs"])
            self.check(engine, "ADD FULLTEXT INDEX ft (d)", INPLACE_LOCKED, facts={"fts_doc_id_index": True})
            self.check(engine, "ADD FULLTEXT INDEX ft2 (b)", INPLACE_LOCKED,
                       ddl=table(engine, keys=["FULLTEXT KEY `ft` (`d`)"]))
        refused = predict("mysql", "ADD FULLTEXT INDEX ft1 (d), ADD FULLTEXT INDEX ft2 (b)")
        self.assertFalse(refused["predicted"])
        self.assertIn("refuses", refused["reason"])
        self.check("mariadb", "ADD FULLTEXT INDEX ft1 (d), ADD FULLTEXT INDEX ft2 (b)", COPY_ONLINE)
        # Rebuilding a table that keeps a FULLTEXT index: M copies (handler0alter.cc:1326-1347,
        # ER_INNODB_FT_LIMIT); Ma rebuilds with a lock while it has one FULLTEXT index (:2729-2760).
        for clause in ("ADD COLUMN x INT NULL", "FORCE"):
            self.check("mysql", clause, COPY, ddl=table("mysql", keys=["FULLTEXT KEY `ft` (`d`)"]))
            self.check("mariadb", clause, REBUILD_LOCKED, ddl=table("mariadb", keys=["FULLTEXT KEY `ft` (`d`)"]))
        # A hidden FTS_DOC_ID left by a dropped FULLTEXT index blocks instant ADD COLUMN on both
        # (live-checked on MySQL 8.4.11 and MariaDB 11.4.13).
        self.check("mysql", "ADD COLUMN x INT NULL", REBUILD, facts={"fts_doc_id_index": True})
        self.check("mariadb", "ADD COLUMN x INT NULL", REBUILD, facts={"fts_doc_id_index": True})

    def test_spatial(self):
        # M handler0alter.cc:1281-1284, :1326-1347; Ma :2729-2760, :2817-2826.
        point = {"mysql": "`g` point NOT NULL", "mariadb": "`g` point NOT NULL"}
        for engine in BOTH:
            self.check(engine, "ADD SPATIAL INDEX sg (g)", INPLACE_LOCKED, ddl=table(engine, [point[engine]]))
            with_index = table(engine, [point[engine]], ["SPATIAL KEY `sg` (`g`)"])
            self.check(engine, "ADD COLUMN x INT NULL", INSTANT, ddl=with_index)
            self.check(engine, "FORCE", REBUILD_LOCKED, ddl=with_index)

    def test_primary_keys(self):
        # M INNOBASE_ALTER_REBUILD ADD_PK_INDEX/DROP_PK_INDEX; :1122-1130 DROP alone copies.
        # Ma :88-103, :2367-2375. ADD PRIMARY KEY makes its columns NOT NULL (both servers).
        for engine in BOTH:
            self.check(engine, "ADD PRIMARY KEY (k)", REBUILD, ddl=small(engine))
            self.check(engine, "ADD PRIMARY KEY (v)", REBUILD, ddl=small(engine))
            self.check(engine, "ADD UNIQUE KEY uk (k)", REBUILD, ddl=small(engine))  # becomes the clustered key
            result = self.check(engine, "DROP PRIMARY KEY, ADD PRIMARY KEY (id, n)", REBUILD)
            self.assertIn("On its own this would be COPY", result["clauses"][0]["reason"])
            self.assertEqual(result["clauses"][0]["algorithm"], "INPLACE")
        self.check("mysql", "DROP PRIMARY KEY", COPY, ddl=small("mysql", ",\n  PRIMARY KEY (`k`)"))
        self.check("mariadb", "DROP PRIMARY KEY", COPY_ONLINE, ddl=small("mariadb", ",\n  PRIMARY KEY (`k`)"))
        # A promoted unique key is the clustered key: dropping it is DROP_PK_INDEX.
        self.check("mysql", "DROP INDEX uk", COPY, ddl=small("mysql", ",\n  UNIQUE KEY `uk` (`k`)"))

    def test_foreign_keys(self):
        # M handler0alter.cc:1023-1030 and Ma :2295-2302: in place only with foreign_key_checks=0.
        fk = "ADD CONSTRAINT fk1 FOREIGN KEY (a) REFERENCES p (id)"
        self.check("mysql", fk, COPY)
        self.check("mariadb", fk, COPY_ONLINE)
        assumed = predict("mysql", fk, facts={"foreign_key_checks": None})
        self.assertTrue(any("foreign_key_checks=ON" in n for n in assumed["notes"]))
        self.check("mysql", fk, INPLACE, facts={"foreign_key_checks": False})
        self.check("mariadb", fk, INSTANT, facts={"foreign_key_checks": False})
        # Without an index on the columns the server adds one (ADD_INDEX).
        new_index = "ADD CONSTRAINT fk1 FOREIGN KEY (n) REFERENCES p (id)"
        for engine in BOTH:
            self.check(engine, new_index, INPLACE, facts={"foreign_key_checks": False})
        child = {e: table(e, keys=["CONSTRAINT `fk1` FOREIGN KEY (`a`) REFERENCES `p` (`id`)"]) for e in BOTH}
        self.check("mysql", "DROP FOREIGN KEY fk1", INPLACE, ddl=child["mysql"])
        self.check("mariadb", "DROP FOREIGN KEY fk1", INSTANT, ddl=child["mariadb"])
        # The server refuses to drop the index a foreign key needs (ER_DROP_INDEX_FK).
        refused = predict("mysql", "DROP INDEX ka", ddl=child["mysql"])
        self.assertFalse(refused["predicted"])
        # MariaDB's online copy is off for a child table with ON DELETE CASCADE (sql_table.cc:10680-10697).
        cascade = table("mariadb", keys=["CONSTRAINT `fk1` FOREIGN KEY (`a`) REFERENCES `p` (`id`) ON DELETE CASCADE"])
        self.check("mariadb", "MODIFY COLUMN n BIGINT NOT NULL DEFAULT 0", COPY, ddl=cascade)

    def test_check_constraints(self):
        # M sql_table.cc:20736 is_any_check_constraints_evaluation_required; Ma
        # ALTER_ADD_CHECK_CONSTRAINT is not an in-place flag (handler0alter.cc:2275-2290).
        self.check("mysql", "ADD CONSTRAINT ck CHECK (n >= 0)", COPY)
        self.check("mysql", "ADD CONSTRAINT ck CHECK (n >= 0) NOT ENFORCED", INSTANT)
        self.check("mysql", "ADD COLUMN x INT CHECK (x > 0)", COPY)
        self.check("mariadb", "ADD CONSTRAINT ck CHECK (n >= 0)", COPY_ONLINE)
        self.check("mysql", "DROP CHECK ck", INSTANT, ddl=table("mysql", keys=["CONSTRAINT `ck` CHECK ((`n` >= 0))"]))
        self.check("mariadb", "DROP CONSTRAINT ck", INSTANT,
                   ddl=table("mariadb", keys=["CONSTRAINT `ck` CHECK (`n` >= 0)"]))
        self.check("mysql", "ALTER COLUMN n SET INVISIBLE", INSTANT)

    def test_table_options(self):
        # M innobase_need_rebuild (handler0alter.cc:930-950): CHANGE_CREATE_OPTION alone rebuilds
        # only for ROW_FORMAT, KEY_BLOCK_SIZE and TABLESPACE, and is not instant. Ma
        # alter_options_need_rebuild (:1541) and :2339-2353: instant.
        for clause in ("COMMENT = 'x'", "AUTO_INCREMENT = 1000", "DEFAULT CHARSET = latin1"):
            self.check("mysql", clause, INPLACE)
            self.check("mariadb", clause, INSTANT)
        unknown = predict("mariadb", "COMMENT = 'x'", facts={"system_tablespace": None})
        self.assertEqual(unknown["needs"], ["system_tablespace"])
        self.check("mariadb", "COMMENT = 'x'", REBUILD, facts={"system_tablespace": True})
        for engine in BOTH:
            for clause in ("ROW_FORMAT = DYNAMIC", "ROW_FORMAT = COMPACT", "ROW_FORMAT = COMPRESSED KEY_BLOCK_SIZE = 8",
                           "ENGINE = InnoDB", "FORCE"):
                self.check(engine, clause, REBUILD)
        self.check("mysql", "ENGINE = MyISAM", COPY)
        self.check("mariadb", "ENGINE = MyISAM", COPY_ONLINE)
        # Combined with another change, a table option rebuilds on MySQL only.
        result = self.check("mysql", "ADD INDEX kd (d), COMMENT = 'x'", REBUILD)
        self.assertIn("COMMENT", result["reason"])
        self.check("mariadb", "ADD INDEX kd (d), COMMENT = 'x'", INPLACE)
        self.check("mysql", "ADD COLUMN x INT NULL, COMMENT = 'x'", REBUILD)
        self.check("mariadb", "ADD COLUMN x INT NULL, COMMENT = 'x'", INSTANT)

    def test_convert_to_character_set(self):
        # Every character column takes the set: latin1 to utf8mb4 is a type change (COPY).
        self.check("mysql", "CONVERT TO CHARACTER SET utf8mb4", COPY)
        self.check("mariadb", "CONVERT TO CHARACTER SET utf8mb4", COPY_ONLINE)
        mb3 = {"mysql": "CREATE TABLE `t1` (\n  `id` int NOT NULL,\n  `a` varchar(20) DEFAULT NULL,\n  `b` varchar(100) "
                        "DEFAULT NULL,\n  PRIMARY KEY (`id`)\n) ENGINE=InnoDB DEFAULT CHARSET=utf8mb3",
               "mariadb": "CREATE TABLE `t1` (\n  `id` int(11) NOT NULL,\n  `a` varchar(20) DEFAULT NULL,\n  `b` "
                          "varchar(100) DEFAULT NULL,\n  PRIMARY KEY (`id`)\n) ENGINE=InnoDB DEFAULT CHARSET=utf8mb3 "
                          "COLLATE=utf8mb3_general_ci"}
        # M: CONVERT TO is ALTER_OPTIONS (sql/parse_tree_nodes.h:4648), so with column changes it
        # rebuilds. Ma: it sets only ALTER_CONVERT_TO (sql/sql_lex.h:4720), which InnoDB ignores.
        self.check("mysql", "CONVERT TO CHARACTER SET utf8mb4", REBUILD, ddl=mb3["mysql"])
        self.check("mariadb", "CONVERT TO CHARACTER SET utf8mb4", INSTANT, ddl=mb3["mariadb"])

    def test_rename_table(self):
        # M sql_table.cc:16759 is_simple_rename_or_index_change; Ma sql_table.cc:11330-11355.
        for engine in BOTH:
            self.check(engine, "RENAME TO t2", INSTANT)
            self.check(engine, "RENAME TO t2, ADD COLUMN x INT NULL", INSTANT)
            refused = predict(engine, "RENAME TO t2, LOCK=NONE")
            self.assertFalse(refused["predicted"])
            self.assertIn("LOCK=EXCLUSIVE", refused["reason"])

    def test_compressed_row_format_is_not_instant(self):
        # M dict0dict.ic:1248 support_instant_add_drop (DICT_TF_GET_ZIP_SSIZE); Ma supports_instant.
        for engine in BOTH:
            result = self.check(engine, "ADD COLUMN x INT NULL", REBUILD,
                                ddl=table(engine, options="ROW_FORMAT=COMPRESSED KEY_BLOCK_SIZE=8"))
            self.assertIn("COMPRESSED", result["reason"])

    def test_order_by_copies(self):
        # M sql_table.cc:13855 is_inplace_alter_impossible; Ma :7893 and online copy needs no ORDER BY.
        for engine in BOTH:
            self.check(engine, "ORDER BY n", COPY)

    def test_explicit_algorithm_and_lock(self):
        # M sql_table.cc:17360-17367, :18454-18530; Ma sql/sql_alter.cc:139 supports_algorithm, :183 supports_lock.
        self.check("mysql", "ADD COLUMN x INT, ALGORITHM=INPLACE", REBUILD)  # handler0alter.cc:1053-1056
        self.check("mariadb", "ADD COLUMN x INT, ALGORITHM=INPLACE", INSTANT)
        self.check("mysql", "ALGORITHM=INSTANT, ADD COLUMN x INT", INSTANT)
        for engine in BOTH:
            for clause in ("ADD INDEX kd (d), ALGORITHM=INSTANT", "MODIFY n BIGINT NOT NULL, ALGORITHM=INPLACE",
                           "MODIFY n BIGINT NOT NULL, LOCK=NONE" if engine == "mysql" else
                           "ADD FULLTEXT INDEX ft (d), ALGORITHM=INPLACE, LOCK=NONE"):
                with self.subTest(engine=engine, clause=clause):
                    refused = predict(engine, clause)
                    self.assertFalse(refused["predicted"])
                    self.assertIn("refuses", refused["reason"])
            self.check(engine, "ADD INDEX kd (d), LOCK=SHARED", INPLACE_LOCKED)
            self.check(engine, "ADD INDEX kd (d), ALGORITHM=COPY", COPY if engine == "mysql" else COPY_ONLINE)
        refused = predict("mysql", "ADD COLUMN x INT, ALGORITHM=INSTANT, LOCK=NONE")
        self.assertIn("refuses", refused["reason"])
        # Ma: LOCK=NONE alone turns a locking in-place change into an online copy (supports_lock).
        result = self.check("mariadb", "ADD FULLTEXT INDEX ft (d), LOCK=NONE", COPY_ONLINE)
        self.assertIn("LOCK=NONE", result["reason"])
        refused = predict("mariadb", "ADD FULLTEXT INDEX ft (d), LOCK=NONE", version="10.11.16-MariaDB")
        self.assertIn("refuses", refused["reason"])
        result = predict("mysql", "ADD COLUMN x INT, ALGORITHM=INPLACE")
        self.assertTrue(any("ALGORITHM=INPLACE" in n for n in result["notes"]))

    def test_mariadb_online_copy_by_version_and_setting(self):
        # Ma sql_table.cc:10650 online_alter_check_supported (absent at mariadb-11.1.6, present
        # at mariadb-11.2.1); :10905-10911 old_mode LOCK_ALTER_TABLE_COPY.
        clause = "MODIFY COLUMN n BIGINT NOT NULL DEFAULT 0"
        self.check("mariadb", clause, COPY_ONLINE)
        self.check("mariadb", clause, COPY, version="10.11.16-MariaDB")
        self.check("mariadb", clause, COPY_ONLINE, version="11.2.1-MariaDB")
        self.check("mariadb", clause, COPY, facts={"old_mode": "UTF8_IS_UTF8MB3,LOCK_ALTER_TABLE_COPY"})
        self.check("mariadb", "ADD COLUMN x INT NOT NULL AUTO_INCREMENT, ADD UNIQUE KEY ux (x)", REBUILD_LOCKED,
                   ddl=small("mariadb", ",\n  PRIMARY KEY (`k`)"))
        text = predict("mariadb", clause)["text"]
        self.assertIn("concurrent writes continue", text)
        self.assertIn("writes wait", predict("mysql", clause)["text"])

    def test_mariadb_alter_algorithm_session_variable(self):
        # Ma sql/sql_alter.cc:257: mariadb-11.4.10 reads alter_algorithm; mariadb-11.5.0 ignores it.
        # ALGORITHM=COPY from the session keeps the online copy (sql_table.cc:10905-10911).
        self.check("mariadb", "ADD INDEX kd (d)", COPY_ONLINE, facts={"alter_algorithm": "COPY"})
        self.check("mariadb", "ADD INDEX kd (d)", INPLACE, facts={"alter_algorithm": "COPY"}, version="11.8.6-MariaDB")

    def test_mysql_old_alter_table(self):
        # M sql_table.cc:17998-18020.
        self.check("mysql", "ADD INDEX kd (d)", COPY, facts={"old_alter_table": True})
        self.check("mysql", "ADD INDEX kd (d), ALGORITHM=INPLACE", INPLACE, facts={"old_alter_table": True})

    def test_wide_rows_are_not_guessed(self):
        # dict0inst.cc:42 is_instant_add_drop_possible: the row size limit (dict0dict.cc:2077).
        columns = ["`w%d` char(60) DEFAULT NULL" % i for i in range(30)]
        result = predict("mysql", "ADD COLUMN x INT", ddl=table("mysql", columns))
        self.assertFalse(result["predicted"])
        self.assertIn("record limit", result["reason"])

    def test_date_not_null_without_default(self):
        # M sql_table.cc:15840-15862, :14520-14560; Ma sql_table.cc:9018-9031 (NO_ZERO_DATE).
        for engine in BOTH:
            result = predict(engine, "ADD COLUMN x DATE NOT NULL",
                             facts={"sql_mode": "STRICT_TRANS_TABLES,NO_ZERO_DATE"})
            self.assertFalse(result["predicted"])
        self.check("mariadb", "ADD COLUMN x DATE NOT NULL", INSTANT)  # MariaDB's default sql_mode allows zero dates


class ReviewFindingTests(unittest.TestCase):
    """Rules from the source review of this module (not covered by the first
    live run)."""
    check = RuleTests.check

    def test_mariadb_nextval_and_autoinc_turn_online_copy_off(self):
        # Ma sql_table.cc:10706-10712 (VCOL_NEXTVAL), :10592 online_alter_check_autoinc.
        self.check("mariadb", "ADD COLUMN x INT DEFAULT (NEXTVAL(s1))", COPY)
        ddl = ("CREATE TABLE `t1` (\n  `id` int(11) NOT NULL,\n  `k` int(11) NOT NULL,\n  `v` int(11) DEFAULT NULL,\n"
               "  PRIMARY KEY (`id`),\n  KEY `kk` (`k`)\n) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 "
               "COLLATE=utf8mb4_uca1400_ai_ci")
        self.check("mariadb", "MODIFY COLUMN k INT NOT NULL AUTO_INCREMENT", COPY_ONLINE, ddl=ddl)
        no_key = ddl.replace("  PRIMARY KEY (`id`),\n", "")
        self.check("mariadb", "MODIFY COLUMN k INT NOT NULL AUTO_INCREMENT", COPY, ddl=no_key)
        self.check("mariadb", "MODIFY COLUMN k INT NOT NULL AUTO_INCREMENT", COPY_ONLINE, ddl=no_key,
                   facts={"sql_mode": "STRICT_TRANS_TABLES,NO_AUTO_VALUE_ON_ZERO"})
        self.check("mysql", "MODIFY COLUMN k INT NOT NULL AUTO_INCREMENT", COPY,
                   ddl=ddl.replace("int(11)", "int").replace("utf8mb4_uca1400_ai_ci", "utf8mb4_0900_ai_ci"))

    def test_mariadb_time_functions_without_parentheses(self):
        # Ma sql/item_timefunc.h:935, :970 (VCOL_TIME_FUNC) are constant for is_non_const_value.
        self.check("mariadb", "ADD COLUMN x DATETIME DEFAULT (CURRENT_TIMESTAMP + INTERVAL 1 DAY)", INSTANT)
        self.check("mariadb", "ADD COLUMN x DATETIME DEFAULT (UTC_TIMESTAMP)", COPY_ONLINE)

    def test_mariadb_timestamp_not_null_copies(self):
        # Ma handler0alter.cc:2609-2648: is_real_null() is never true of a NOT NULL field.
        ddl = table("mariadb", ["`t2` timestamp NULL DEFAULT NULL"])
        for clause in ("MODIFY COLUMN t2 TIMESTAMP NOT NULL",
                       "MODIFY COLUMN t2 TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP"):
            self.check("mariadb", clause, COPY_ONLINE, ddl=ddl)
        self.check("mysql", "MODIFY COLUMN t2 TIMESTAMP NOT NULL", REBUILD,
                   ddl=table("mysql", ["`t2` timestamp NULL DEFAULT NULL"]))

    def test_mariadb_session_copy_applies_to_rename(self):
        # mariadb-11.4.10 sql/sql_table.cc:11127-11130 tests algorithm(thd) for a plain rename.
        self.check("mariadb", "RENAME TO t2", COPY_ONLINE, facts={"alter_algorithm": "COPY"})
        self.check("mariadb", "RENAME TO t2", INSTANT, facts={"alter_algorithm": "COPY"}, version="11.5.2-MariaDB")

    def test_fts_doc_id_column_is_kept(self):
        # M handler0alter.cc:1286-1316, Ma :2571-2604: renaming or dropping FTS_DOC_ID copies.
        ddl = {
            "mysql": "CREATE TABLE `t1` (\n  `k` int NOT NULL,\n  `d` varchar(60) DEFAULT NULL,\n  `FTS_DOC_ID` bigint "
                     "unsigned NOT NULL AUTO_INCREMENT,\n  PRIMARY KEY (`k`),\n  UNIQUE KEY `FTS_DOC_ID_INDEX` "
                     "(`FTS_DOC_ID`),\n  FULLTEXT KEY `ft` (`d`)\n) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 "
                     "COLLATE=utf8mb4_0900_ai_ci",
            "mariadb": "CREATE TABLE `t1` (\n  `k` int(11) NOT NULL,\n  `d` varchar(60) DEFAULT NULL,\n  `FTS_DOC_ID` "
                       "bigint(20) unsigned NOT NULL AUTO_INCREMENT,\n  PRIMARY KEY (`k`),\n  UNIQUE KEY "
                       "`FTS_DOC_ID_INDEX` (`FTS_DOC_ID`),\n  FULLTEXT KEY `ft` (`d`)\n) ENGINE=InnoDB DEFAULT "
                       "CHARSET=utf8mb4 COLLATE=utf8mb4_uca1400_ai_ci"}
        for engine in BOTH:
            result = self.check(engine, "RENAME COLUMN FTS_DOC_ID TO doc_id", COPY if engine == "mysql" else COPY_ONLINE,
                                ddl=ddl[engine])
            self.assertIn("FTS_DOC_ID", result["reason"])
            # A visible FTS_DOC_ID is not DICT_TF2_FTS_HAS_DOC_ID: a virtual column with an index copies
            # (M handler0alter.cc:1196-1203, Ma :2475-2484).
            self.check(engine, "ADD COLUMN v INT AS (k + 1) VIRTUAL, ADD INDEX kv (v)",
                       COPY if engine == "mysql" else COPY_ONLINE, ddl=ddl[engine])
        # With the hidden FTS_DOC_ID an existing FULLTEXT index brings, it stays in place.
        hidden = table("mysql", keys=["FULLTEXT KEY `ft` (`d`)"])
        self.check("mysql", "ADD COLUMN v INT AS (a + 1) VIRTUAL, ADD INDEX kv (v)", INPLACE_LOCKED, ddl=hidden)


class GateTests(unittest.TestCase):
    def test_versions(self):
        # MySQL 5.7 is named with why it is not predicted (no INSTANT there).
        result = predict("mysql", "ADD COLUMN x INT", version="5.7.44-log")
        self.assertFalse(result["predicted"])
        self.assertIsNone(result["algorithm"])
        self.assertEqual(result["reason"], "MySQL 5.7.44 is not predicted: it has no ALGORITHM=INSTANT (MySQL 8.0.12 "
                                           "added it), and the rules were checked for MySQL 8.4 and 9.x.")
        for engine, version in (("mysql", "8.0.36"), ("mariadb", "10.6.20-MariaDB"),
                                ("mariadb", "10.5.0")):
            result = predict(engine, "ADD COLUMN x INT", version=version)
            self.assertFalse(result["predicted"])
            self.assertIn("older servers: not predicted", result["reason"].lower())
        for engine, version in (("mysql", "26.7.0"), ("mariadb", "13.1.0-MariaDB")):
            result = predict(engine, "ADD COLUMN x INT", version=version)
            self.assertFalse(result["predicted"])
            self.assertIn("newer", result["reason"])
        self.assertTrue(predict("mysql", "ADD COLUMN x INT", version="9.7.0")["predicted"])
        self.assertTrue(predict("mariadb", "ADD COLUMN x INT", version="5.5.5-10.11.16-MariaDB")["predicted"])
        self.assertTrue(aa.predict("ALTER TABLE t1 ADD COLUMN x INT", MYSQL_BASE, "percona", "8.4.5-5",
                                   FACTS["mysql"])["predicted"])
        self.assertFalse(aa.predict("ALTER TABLE t1 ADD COLUMN x INT", MYSQL_BASE, "unknown", "8.4.5",
                                    FACTS["mysql"])["predicted"])

    def test_defaults_are_stated(self):
        result = predict("mysql", "ADD INDEX kd (d)", merge=False)
        self.assertTrue(result["predicted"])
        self.assertTrue(any(n.startswith("Assumes the server defaults") for n in result["notes"]))
        result = predict("mysql", "ADD INDEX kd (d)")
        self.assertFalse(any(n.startswith("Assumes") for n in result["notes"]))

    def test_outside_the_rules(self):
        cases = [
            ("mysql", "ADD COLUMN x INT", table("mysql").replace("ENGINE=InnoDB", "ENGINE=MyISAM"), "InnoDB"),
            ("mysql", "ADD COLUMN x INT", table("mysql") + "\n/*!50100 PARTITION BY HASH (`id`)\nPARTITIONS 4 */",
             "Partitioned"),
            ("mariadb", "ADD COLUMN x INT", table("mariadb") + " WITH SYSTEM VERSIONING", "System-versioned"),
            ("mysql", "ADD PARTITION (PARTITION p1 VALUES LESS THAN (10))", None, "PARTITION"),
            ("mysql", "DISCARD TABLESPACE", None, "tablespace"),
            ("mysql", "FROBNICATE", None, "outside"),
            ("mysql", "ADD COLUMN x INT REFERENCES p (id)", None, "REFERENCES"),
            ("mysql", "MODIFY COLUMN v INT AS (a + 2) VIRTUAL",
             table("mysql", ["`v` int GENERATED ALWAYS AS ((`a` + 1)) VIRTUAL"]), "generated"),
            ("mysql", "RENAME COLUMN a TO a2", table("mysql", ["`v` int GENERATED ALWAYS AS ((`a` + 1)) VIRTUAL"]),
             "renamed or dropped"),
            ("mysql", "DROP COLUMN zz", None, "zz"),
            ("mysql", "ADD COLUMN x VECTOR(3)", None, "VECTOR"),
        ]
        for engine, clause, ddl, word in cases:
            with self.subTest(clause=clause):
                result = predict(engine, clause, ddl=ddl)
                self.assertFalse(result["predicted"])
                self.assertIsNone(result["algorithm"])
                self.assertIn(word.lower(), (result["reason"] + " ".join(c["reason"] for c in result["clauses"]))
                              .lower())
        other = aa.predict("ALTER TABLE other ADD COLUMN x INT", MYSQL_BASE, "mysql", "8.4.11", FACTS["mysql"])
        self.assertIn("not t1", other["reason"])
        ignore = aa.predict("ALTER IGNORE TABLE t1 ADD UNIQUE KEY u (n)", MYSQL_BASE, "mysql", "8.4.11", FACTS["mysql"])
        self.assertFalse(ignore["predicted"])
        self.assertFalse(aa.predict("SELECT 1", MYSQL_BASE, "mysql", "8.4.11")["predicted"])
        self.assertFalse(aa.predict("ALTER TABLE t1 ADD COLUMN x INT", "not a table", "mysql", "8.4.11")["predicted"])
        self.assertFalse(aa.predict(None, None, None, None)["predicted"])

    def test_an_unknown_clause_leaves_the_others_predicted(self):
        result = predict("mysql", "ADD INDEX kd (d), FROBNICATE")
        self.assertFalse(result["predicted"])
        self.assertEqual(result["clauses"][0]["algorithm"], "INPLACE")
        self.assertIsNone(result["clauses"][1]["algorithm"])


class ParserTests(unittest.TestCase):
    def test_comments_quotes_and_order(self):
        sql = ("ALTER /* hint */ TABLE `t1` -- trailing\n ALGORITHM = DEFAULT, ADD COLUMN `x y` INT /*!80023 INVISIBLE */"
               " COMMENT 'a, b (c)', ADD INDEX `k,1` (`x y`) ; ")
        result = aa.predict(sql, MYSQL_BASE, "mysql", "8.4.11", FACTS["mysql"])
        self.assertTrue(result["predicted"], result["reason"])
        self.assertEqual([c["text"] for c in result["clauses"]],
                         ["ADD COLUMN `x y` INT /*!80023 INVISIBLE */ COMMENT 'a, b (c)'", "ADD INDEX `k,1` (`x y`)"])
        self.assertEqual(result["algorithm"], "INPLACE")

    def test_qualified_and_case(self):
        result = aa.predict("alter table db.T1 add column x int", MYSQL_BASE, "mysql", "8.4.11", FACTS["mysql"])
        self.assertTrue(result["predicted"])

    def test_mariadb_show_create_spellings(self):
        ddl = ("CREATE TABLE `t1` (\n  `id` int(11) NOT NULL,\n  `j` longtext CHARACTER SET utf8mb4 COLLATE utf8mb4_bin "
               "DEFAULT NULL CHECK (json_valid(`j`)),\n  `t` timestamp NOT NULL DEFAULT current_timestamp() ON UPDATE "
               "current_timestamp(),\n  `z` varchar(10) /*M!100301 COMPRESSED*/ DEFAULT NULL,\n  PRIMARY KEY (`id`)\n"
               ") ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_uca1400_ai_ci")
        result = aa.predict("ALTER TABLE t1 ADD COLUMN x INT", ddl, "mariadb", "11.4.13-MariaDB", FACTS["mariadb"])
        self.assertFalse(result["predicted"])  # compressed columns are outside the rules
        result = aa.predict("ALTER TABLE t1 ADD COLUMN x INT", ddl.replace(" /*M!100301 COMPRESSED*/", ""), "mariadb",
                            "11.4.13-MariaDB", FACTS["mariadb"])
        self.assertEqual(outcome(result), INSTANT)


class TextTests(unittest.TestCase):
    def test_outcome_sentences(self):
        self.assertEqual(aa.outcome_text("INSTANT", False, True), "Changes only table metadata; no rows are copied.")
        self.assertEqual(aa.outcome_text("INPLACE", True, True), "Rebuilds the table in place; concurrent writes continue.")
        self.assertIn("without rebuilding", aa.outcome_text("INPLACE", False, True))
        self.assertIn("writes wait until it finishes", aa.outcome_text("INPLACE", True, False))
        self.assertEqual(aa.outcome_text("COPY", True, False),
                         "Copies the table; writes wait until it finishes (reads continue).")
        self.assertIn("applied before", aa.outcome_text("COPY", True, True, online_copy=True))
        self.assertEqual(aa.outcome_text(None, None, None), "Not predicted.")

    def test_every_rule_has_reason_and_source(self):
        for name, (reason, source) in aa.RULES.items():
            self.assertTrue(reason.endswith("."), name)
            if not name.startswith("unknown."):
                self.assertIn("-server ", source, name)

    def test_summary_and_clause_fields(self):
        result = predict("mysql", "ADD INDEX kd (d)")
        self.assertEqual(result["summary"], "INPLACE, no rebuild")
        clause = result["clauses"][0]
        self.assertEqual(set(clause), {"text", "algorithm", "rebuild", "concurrent_dml", "summary", "outcome",
                                       "reason", "source"})
        self.assertEqual(predict("mysql", "FORCE")["summary"], "INPLACE, rebuilds the table")
        self.assertEqual(predict("mysql", "ORDER BY n")["summary"], "COPY, copies the table")
        self.assertEqual(predict("mysql", "DROP COLUMN n")["summary"], "INSTANT, metadata only")


def _facts_for(data, case):
    """The facts the editor would read, from the recording."""
    settings = data.get("settings") or {}
    facts = {"sql_mode": data["sql_mode"], "innodb_page_size": data["innodb_page_size"],
             "foreign_key_checks": not any("foreign_key_checks = 0" in s for s in case["session"]),
             "referenced_columns": case.get("referenced_columns", []), "fts_doc_id_index": False,
             "default_collations": settings.get("default_collations")}
    if data["engine"] == "mysql":
        facts["old_alter_table"] = settings.get("old_alter_table") in ("1", "ON")
        versions = case["attempts"]["default"].get("row_versions") or case["attempts"]["instant"].get("row_versions")
        facts["total_row_versions"] = versions[0] if versions else 0
    else:
        for name in ("innodb_instant_alter_column_allowed", "alter_algorithm", "old_mode"):
            facts[name] = settings.get(name)
        for statement in case["session"]:
            if "alter_algorithm" in statement:
                facts["alter_algorithm"] = statement.split("=", 1)[1].strip().strip("'")
        facts["innodb_strict_mode"] = settings.get("innodb_strict_mode") in ("1", "ON")
        facts["innodb_file_per_table"] = settings.get("innodb_file_per_table", "1") in ("1", "ON")
        space = case["attempts"]["default"].get("space_before")
        facts["system_tablespace"] = space == 0 if space is not None else False
    return facts


class LiveFixtureTests(unittest.TestCase):
    """Every case run on the lab servers: what the predictor says against
    what the server accepted (scripts/record-alter-algorithm-fixtures.py)."""

    def load(self):
        out = []
        for name in sorted(os.listdir(FIXTURES)):
            if name.startswith("live-") and name.endswith(".json"):
                with open(os.path.join(FIXTURES, name), encoding="utf-8") as handle:
                    out.append(json.load(handle))
        self.assertEqual({d["engine"] for d in out}, {"mysql", "mariadb"})
        return out

    def test_statements_match_the_server(self):
        for data in self.load():
            self.assertGreater(len(data["cases"]), 80)
            for case in data["cases"]:
                with self.subTest(server=data["server"], case=case["id"]):
                    result = aa.predict(case["alter"], case["create_table"], data["engine"], data["version"],
                                        _facts_for(data, case))
                    observed = case["observed"]
                    if observed["algorithm"] is None:
                        self.assertFalse(result["predicted"], result["reason"])
                    else:
                        self.assertTrue(result["predicted"], result["reason"])
                        self.assertEqual(
                            outcome(result),
                            (observed["algorithm"], observed["rebuild"], observed["concurrent_dml"]),
                            result["reason"])

    def test_explicit_requests_match_the_server(self):
        for data in self.load():
            for case in data["cases"]:
                if case["observed"]["algorithm"] is None:
                    continue
                for name, attempt in sorted(case["attempts"].items()):
                    if name == "default":
                        continue
                    with self.subTest(server=data["server"], case=case["id"], attempt=name):
                        result = aa.predict(attempt["sql"], case["create_table"], data["engine"], data["version"],
                                            _facts_for(data, case))
                        if not attempt["ok"]:
                            self.assertFalse(result["predicted"], attempt["message"])
                            self.assertIn("refuses", result["reason"])
                        elif name == "instant":
                            self.assertEqual(result["algorithm"], "INSTANT", result["reason"])
                        elif name.startswith("inplace"):
                            self.assertIn(result["algorithm"], ("INSTANT", "INPLACE"), result["reason"])
                            self.assertEqual(bool(result["rebuild"]), bool(attempt["rebuilt"]), result["reason"])
                        else:
                            self.assertEqual(result["algorithm"], "COPY", result["reason"])


class DuckDBConversionTests(unittest.TestCase):
    SOURCE_RE = r"^(?:(?:mariadb-server 11\.4|AliSQL) [a-z].+:\d+|lab: (?:MariaDB|AliSQL) \d.+)"

    def predict(self, engine, body="id INT PRIMARY KEY", variables=None, options="", temporary=False,
                alter="ENGINE=DuckDB", unread=False, extra_facts=None, version=None, expect_algorithm="auto"):
        ddl = "CREATE %sTABLE t1 (%s) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 %s" % (
            "TEMPORARY " if temporary else "", body, options)
        facts = dict(FACTS[engine])
        if extra_facts:
            for key, value in extra_facts.items():
                if value is None:
                    facts.pop(key, None)
                else:
                    facts[key] = value
        if not unread:
            known = ({"duckdb_require_primary_key": "ON"} if engine == "mariadb" else
                     {"duckdb_mode": "ON", "duckdb_require_primary_key": "ON"})
            facts["duckdb_variables"] = dict(known, **(variables or {}))
        ver = version or ("8.0.44-3" if engine == "mysql" else VERSIONS[engine])
        result = aa.predict("ALTER TABLE t1 " + alter, ddl, engine, ver, facts)
        if expect_algorithm == "auto":
            expected = ("COPY" if engine == "mariadb" and not temporary and "PARTITION" not in options.upper()
                        else None)
        else:
            expected = expect_algorithm
        self.assertEqual(result["algorithm"], expected, result)
        self.assertEqual(result["predicted"], expected is not None, result)
        self.assertIn("duckdb", result)
        for kind in ("blockers", "changes"):
            for item in result["duckdb"][kind]:
                self.assertEqual(set(item), {"code", "text", "source"})
                self.assertRegex(item["source"], self.SOURCE_RE)
        return result

    def codes(self, result, kind="blockers"):
        return {item["code"] for item in result["duckdb"][kind]}

    def test_unknown_variables_need_read_and_assume_defaults(self):
        for engine in BOTH:
            expected_note = (
                "If duckdb_require_primary_key is ON (the default; this server's setting was not read), "
                "DuckDB refuses this table: " +
                ("it has no primary key." if engine == "mariadb" else "it has no primary key or NOT NULL unique key.")
            )
            for facts in ({}, {"duckdb_variables": None}):
                with self.subTest(engine=engine, facts=facts):
                    result = aa.predict("ALTER TABLE t1 ENGINE=dUcKdB", small(engine),
                                        engine, VERSIONS[engine], facts)
                    self.assertEqual(result["algorithm"], "COPY")
                    self.assertIn("duckdb_variables", result["needs"])
                    self.assertEqual(self.codes(result), set())
                    self.assertIn(expected_note, result["notes"])
                    notes = " ".join(result["notes"])
                    for setting in ("duckdb_require_primary_key=ON", "duckdb_use_double_for_decimal=ON"):
                        self.assertIn(setting, notes)
                    if engine == "mysql":
                        self.assertIn("duckdb_support_auto_increment=OFF", notes)
                        self.assertIn("duckdb_convert_tables_with_generated_columns=ON", notes)
                    self.assertIn("availability is unknown", notes)
            # Partial variable reads where duckdb_require_primary_key is absent stay conditional too.
            partial = {"duckdb_dml_in_batch": "ON"} if engine == "mariadb" else {"duckdb_mode": "ON"}
            with self.subTest(engine=engine, partial=partial):
                result = aa.predict("ALTER TABLE t1 ENGINE=DuckDB", small(engine),
                                    engine, VERSIONS[engine], {"duckdb_variables": partial})
                self.assertEqual(self.codes(result), set())
                self.assertIn(expected_note, result["notes"])
            # When duckdb_require_primary_key IS read as ON, the definite blocker stays.
            read_on = dict(partial, duckdb_require_primary_key="ON")
            with self.subTest(engine=engine, read_on=read_on):
                result = aa.predict("ALTER TABLE t1 ENGINE=DuckDB", small(engine),
                                    engine, VERSIONS[engine], {"duckdb_variables": read_on})
                self.assertEqual(self.codes(result), {"primary_key"})
                self.assertNotIn(expected_note, result["notes"])
        # MariaDB with a NOT NULL unique key still has no primary key.
        not_null_unique = small("mariadb", ", UNIQUE KEY u (k)")
        mdb_unique = aa.predict("ALTER TABLE t1 ENGINE=DuckDB", not_null_unique, "mariadb", VERSIONS["mariadb"])
        self.assertEqual(self.codes(mdb_unique), set())
        self.assertTrue(any("it has no primary key." in n for n in mdb_unique["notes"]))
        # AliSQL accepts a NOT NULL unique key, so no conditional primary-key note is needed.
        ali_unique = aa.predict("ALTER TABLE t1 ENGINE=DuckDB", small("mysql", ", UNIQUE KEY u (k)"),
                                "mysql", "8.0.44-3")
        self.assertEqual(self.codes(ali_unique), set())
        self.assertFalse(any("duckdb_require_primary_key is ON" in n for n in ali_unique["notes"]))

    def test_unavailable_has_only_one_blocker(self):
        for engine, variables in (("mariadb", {}), ("mariadb", {"unrelated": "ON"}),
                                  ("mysql", {}), ("mysql", {"duckdb_mode": "NONE"}),
                                  ("mysql", {"duckdb_mode": "OFF"})):
            with self.subTest(engine=engine, variables=variables):
                result = aa.predict("ALTER TABLE t1 ENGINE=DuckDB", small(engine), engine, VERSIONS[engine],
                                    {"duckdb_variables": variables})
                self.assertEqual(result["algorithm"], "COPY")
                self.assertEqual(len(result["duckdb"]["blockers"]), 1)
                self.assertEqual(self.codes(result), {"unavailable"})
                self.assertEqual(result["duckdb"]["changes"], [])
                self.assertNotIn("duckdb_variables", result["needs"])

    def test_primary_and_unique_candidates(self):
        cases = (("id INT", False), ("id INT PRIMARY KEY", True),
                 ("id INT NOT NULL, UNIQUE KEY u(id)", True),
                 ("id INT, UNIQUE KEY u(id)", False),
                 ("id INT NOT NULL, v INT, UNIQUE KEY u(id,v)", False),
                 ("id VARCHAR(20) NOT NULL, UNIQUE KEY u(id(5))", True))
        for engine in BOTH:
            for body, candidate in cases:
                with self.subTest(engine=engine, body=body):
                    result = self.predict(engine, body)
                    has_pk = "PRIMARY KEY" in body
                    self.assertEqual("primary_key" in self.codes(result),
                                     not (has_pk or (engine == "mysql" and candidate)))
                    result = self.predict(engine, body, {"duckdb_require_primary_key": "OFF"})
                    self.assertNotIn("primary_key", self.codes(result))

    def test_charsets_and_binary_types(self):
        for engine in BOTH:
            for charset in ("utf8", "utf8mb3", "utf8mb4", "ascii", "latin1", "ucs2", "utf16", "gbk"):
                with self.subTest(engine=engine, charset=charset):
                    result = self.predict(engine, "id INT PRIMARY KEY, v VARCHAR(20) CHARACTER SET " + charset)
                    self.assertEqual("charset" in self.codes(result),
                                     charset in ("ucs2", "utf16", "gbk") or
                                     (charset == "latin1" and engine == "mariadb"))
            result = self.predict(engine, "id INT PRIMARY KEY, b BLOB, vb VARBINARY(20), b2 BINARY(10)")
            self.assertNotIn("charset", self.codes(result))
            result = self.predict(engine, "id INT PRIMARY KEY, v TEXT", options="DEFAULT CHARSET=ucs2")
            self.assertIn("charset", self.codes(result))

    def test_temporary_partitioned_and_spatial_blockers(self):
        for engine in BOTH:
            with self.subTest(engine=engine):
                self.assertEqual(self.codes(self.predict(engine, temporary=True)), {"temporary"})
                result = self.predict(engine, options="/*!50100 PARTITION BY HASH(id) PARTITIONS 2 */")
                # Lab: MariaDB 11.8.10 (plugin 2.0.1) refuses with ERROR 1572; AliSQL
                # 8.0.44-3 converted a partitioned InnoDB table, so no blocker there.
                self.assertEqual(self.codes(result), {"partitioned"} if engine == "mariadb" else set())
            for spatial_type in sorted(aa._GEOMETRY):
                with self.subTest(engine=engine, spatial_type=spatial_type):
                    self.assertEqual(self.codes(self.predict(engine, "id INT PRIMARY KEY, g " + spatial_type)),
                                     {"geometry"})

    def test_generated_columns(self):
        for engine in BOTH:
            for storage in ("VIRTUAL", "STORED"):
                for enabled in ("ON", "OFF"):
                    with self.subTest(engine=engine, storage=storage, enabled=enabled):
                        result = self.predict(engine, "id INT PRIMARY KEY, g INT AS (id + 1) " + storage,
                                              {"duckdb_convert_tables_with_generated_columns": enabled})
                        blocked = engine == "mariadb" or enabled == "OFF"
                        self.assertEqual("generated" in self.codes(result), blocked)
                        self.assertEqual("stored_generated" in self.codes(result, "changes"),
                                         not blocked and storage == "STORED")

    def test_unread_generated_setting_is_a_conditional_note(self):
        # AliSQL: the setting was not read, so the default (ON) is assumed and
        # the refusal it would cause when OFF is stated as a condition.
        for storage in ("VIRTUAL", "STORED"):
            with self.subTest(storage=storage):
                result = self.predict("mysql", "id INT PRIMARY KEY, g INT AS (id + 1) " + storage)
                self.assertNotIn("generated", self.codes(result))
                self.assertIn("If duckdb_convert_tables_with_generated_columns is OFF (this server's setting "
                              "was not read), DuckDB refuses this table: Column `g` is generated.", result["notes"])
                self.assertEqual("stored_generated" in self.codes(result, "changes"), storage == "STORED")
        # A read setting never produces the conditional note.
        for enabled in ("ON", "OFF"):
            result = self.predict("mysql", "id INT PRIMARY KEY, g INT AS (id + 1) VIRTUAL",
                                  {"duckdb_convert_tables_with_generated_columns": enabled})
            self.assertFalse(any(n.startswith("If duckdb_convert_tables_with_generated_columns")
                                 for n in result["notes"]))

    def test_invisible_column_blocker_both_engines(self):
        for engine, body, expected_source in (
                ("mariadb", "id INT PRIMARY KEY, v INT INVISIBLE",
                 "mariadb-server 11.4 storage/duckdb/convertor/ddl_convertor.cc:499-503"),
                ("mysql", "id INT PRIMARY KEY, v INT INVISIBLE",
                 "AliSQL storage/duckdb/ddl_convertor.cc:191-195"),
                ("mysql", "my_row_id bigint unsigned NOT NULL AUTO_INCREMENT /*!80023 INVISIBLE */, "
                          "v INT, PRIMARY KEY (my_row_id)",
                 "AliSQL storage/duckdb/ddl_convertor.cc:191-195")):
            with self.subTest(engine=engine, body=body):
                result = self.predict(engine, body)
                self.assertEqual(self.codes(result), {"invisible"})
                self.assertEqual(result["duckdb"]["blockers"][0]["source"], expected_source)
        for engine in BOTH:
            expected_source = ("mariadb-server 11.4 storage/duckdb/convertor/ddl_convertor.cc:499-503"
                               if engine == "mariadb" else "AliSQL storage/duckdb/ddl_convertor.cc:191-195")
            alters = ["ADD COLUMN x INT INVISIBLE, ENGINE=DuckDB",
                      "MODIFY COLUMN v INT INVISIBLE, ENGINE=DuckDB"]
            if engine == "mysql":
                alters.append("ALTER COLUMN v SET INVISIBLE, ENGINE=DuckDB")
            for alter in alters:
                with self.subTest(engine=engine, alter=alter):
                    result = self.predict(engine, "id INT PRIMARY KEY, v INT", alter=alter)
                    self.assertEqual(self.codes(result), {"invisible"})
                    self.assertEqual(result["duckdb"]["blockers"][0]["source"], expected_source)
            make_visible = ("MODIFY COLUMN v INT, ENGINE=DuckDB" if engine == "mariadb" else
                            "ALTER COLUMN v SET VISIBLE, ENGINE=DuckDB")
            with self.subTest(engine=engine, alter=make_visible):
                result = self.predict(engine, "id INT PRIMARY KEY, v INT INVISIBLE", alter=make_visible)
                self.assertNotIn("invisible", self.codes(result))

    def test_alisql_functional_index(self):
        result = self.predict("mysql", "id INT PRIMARY KEY, KEY f ((id + 1))")
        self.assertEqual(self.codes(result), {"functional_index"})

    def test_auto_increment(self):
        for engine in BOTH:
            for enabled in ("ON", "OFF"):
                with self.subTest(engine=engine, enabled=enabled):
                    result = self.predict(engine, "id INT PRIMARY KEY AUTO_INCREMENT",
                                          {"duckdb_support_auto_increment": enabled})
                    self.assertEqual("auto_increment" in self.codes(result), engine == "mariadb")
                    self.assertEqual("auto_increment" in self.codes(result, "changes"),
                                     engine == "mysql" and enabled == "OFF")
                    if engine == "mysql" and enabled == "OFF":
                        self.assertIn("does not restore", str(result["duckdb"]["changes"]))

    def test_indexes_uniqueness_and_foreign_keys(self):
        for engine in BOTH:
            for index in ("KEY v_idx(v)", "UNIQUE KEY v_idx(v)"):
                with self.subTest(engine=engine, index=index):
                    result = self.predict(engine, "id INT PRIMARY KEY, v INT, " + index +
                                          ", CONSTRAINT fk FOREIGN KEY (v) REFERENCES parent(id)")
                    changes = {i["code"]: i for i in result["duckdb"]["changes"]}
                    self.assertIn("uniqueness", changes)
                    # MariaDB keeps the index unbuilt; AliSQL removes it (lab, 8.0.44-3).
                    self.assertIn("indexes", changes)
                    self.assertIn("not built" if engine == "mariadb" else "removed from the table definition",
                                  changes["indexes"]["text"])
                    if engine == "mariadb":
                        self.assertEqual(self.codes(result), {"foreign_keys"})
                        self.assertNotIn("foreign_keys", changes)
                    else:
                        self.assertEqual(self.codes(result), set())
                        self.assertEqual(changes["foreign_keys"]["text"], "Foreign keys of this table are dropped.")
                        self.assertEqual(changes["foreign_keys"]["source"], "lab: AliSQL 8.0.44-3")
            result = self.predict(engine, "id INT", {"duckdb_require_primary_key": "OFF"})
            self.assertEqual(result["duckdb"]["changes"], [])

    def test_foreign_keys_lab_rules(self):
        fk_body = "id INT PRIMARY KEY, v INT, KEY v_idx(v), CONSTRAINT fk FOREIGN KEY (v) REFERENCES parent(id)"
        # MariaDB refuses conversion on a table with existing foreign keys even
        # with DROP FOREIGN KEY in the same statement or foreign_key_checks=0.
        for label, alter, extra in (
                ("plain", "ENGINE=DuckDB", {}),
                ("drop_same_stmt", "DROP FOREIGN KEY fk, ENGINE=DuckDB", {}),
                ("fk_checks_off", "ENGINE=DuckDB", {"foreign_key_checks": False})):
            with self.subTest(case=label):
                result = self.predict("mariadb", fk_body, alter=alter, extra_facts=extra)
                blockers = {i["code"]: i for i in result["duckdb"]["blockers"]}
                self.assertIn("foreign_keys", blockers)
                self.assertIn("Drop its foreign keys in a separate ALTER TABLE ... DROP FOREIGN KEY first",
                              blockers["foreign_keys"]["text"])
                self.assertEqual(blockers["foreign_keys"]["source"], "lab: MariaDB 11.8.10 plugin 2.0.1")
                self.assertNotIn("foreign_keys", self.codes(result, "changes"))
        # MariaDB refuses when another table's FK references this table; unread
        # referenced_columns stays unknown with a note and requests the fact.
        result = self.predict("mariadb", extra_facts={"referenced_columns": ["id"]})
        blockers = {i["code"]: i for i in result["duckdb"]["blockers"]}
        self.assertEqual(set(blockers), {"referenced_by_foreign_key"})
        self.assertEqual(blockers["referenced_by_foreign_key"]["source"], "lab: MariaDB 11.8.10 plugin 2.0.1")
        unread_refs = self.predict("mariadb", extra_facts={"referenced_columns": None})
        self.assertEqual(self.codes(unread_refs), set())
        self.assertIn("referenced_columns", unread_refs["needs"])
        self.assertTrue(any("not checked" in n and "referenced" in n for n in unread_refs["notes"]))
        # MariaDB ADD FOREIGN KEY on a table without existing FKs is a change.
        added = self.predict("mariadb", "id INT PRIMARY KEY, v INT, KEY v_idx(v)",
                             alter="ADD CONSTRAINT fk FOREIGN KEY (v) REFERENCES parent(id), ENGINE=DuckDB")
        self.assertEqual(self.codes(added), set())
        changes = {i["code"]: i for i in added["duckdb"]["changes"]}
        self.assertIn("the foreign key is not created", changes["foreign_keys"]["text"])
        self.assertEqual(changes["foreign_keys"]["source"], "lab: MariaDB 11.8.10 plugin 2.0.1")
        # AliSQL allows referenced parents without requesting referenced_columns,
        # and reports ADD FOREIGN KEY on a clean table as ignored.
        for extra in ({"referenced_columns": ["id"]}, {"referenced_columns": None}):
            ali_parent = self.predict("mysql", extra_facts=extra)
            self.assertEqual(self.codes(ali_parent), set())
            self.assertNotIn("referenced_columns", ali_parent["needs"])
        ali_added = self.predict("mysql", "id INT PRIMARY KEY, v INT",
                                 alter="ADD CONSTRAINT fk FOREIGN KEY (v) REFERENCES parent(id), ENGINE=DuckDB")
        self.assertEqual(self.codes(ali_added), set())
        self.assertIn("foreign_keys", self.codes(ali_added, "changes"))

    def test_alisql_promotes_a_unique_candidate_and_removes_checks(self):
        # Secondary indexes only: names indexes, not CHECK constraints.
        result = self.predict("mysql", "id INT NOT NULL, v INT, UNIQUE KEY u_id(id), KEY v_idx(v)")
        self.assertEqual(self.codes(result), set())
        changes = {i["code"]: i["text"] for i in result["duckdb"]["changes"]}
        self.assertIn("Unique key `u_id` becomes the PRIMARY KEY.", changes["primary_key_promoted"])
        self.assertEqual(changes["indexes"], "Secondary and UNIQUE indexes are removed from the table definition.")
        self.assertNotIn("CHECK", changes["indexes"])
        # CHECK constraints only: names CHECK constraints, not indexes.
        result = self.predict("mysql", "id INT PRIMARY KEY, a INT, CONSTRAINT c1 CHECK (a > 0)")
        changes = {i["code"]: i["text"] for i in result["duckdb"]["changes"]}
        self.assertEqual(changes["indexes"], "CHECK constraints are removed from the table definition.")
        self.assertNotIn("indexes", changes["indexes"].lower())
        # Both indexes and CHECK constraints: names both.
        result = self.predict("mysql", "id INT PRIMARY KEY, a INT, KEY ka(a), CONSTRAINT c1 CHECK (a > 0)")
        changes = {i["code"]: i["text"] for i in result["duckdb"]["changes"]}
        self.assertEqual(changes["indexes"],
                         "Secondary and UNIQUE indexes and CHECK constraints are removed from the table definition.")
        # Neither: no removal change.
        result = self.predict("mysql", "id INT PRIMARY KEY, a INT")
        self.assertNotIn("indexes", self.codes(result, "changes"))
        self.assertNotIn("primary_key_promoted", self.codes(result, "changes"))

    def test_mariadb_collation_mapping_and_timestamp(self):
        result = self.predict("mariadb", "id INT PRIMARY KEY, v VARCHAR(20), ts TIMESTAMP")
        changes = {i["code"]: i["text"] for i in result["duckdb"]["changes"]}
        self.assertIn("TIMESTAMPTZ", changes["timestamp"])
        for mapping in ("utf8mb3, utf8mb4 and ascii", "_bin, _as_cs and _ai_cs to POSIX",
                        "_ai_ci to NOCASE.NOACCENT", "_as_ci and _tolower_ci to NOCASE"):
            self.assertIn(mapping, changes["collations"])
        self.assertNotIn("non-UTF8", changes["collations"])
        self.assertNotIn("latin1", changes["collations"])

    def test_alisql_collation_mapping_and_timestamp(self):
        result = self.predict("mysql", "id INT PRIMARY KEY, v VARCHAR(20), ts TIMESTAMP")
        by_code = {i["code"]: i for i in result["duckdb"]["changes"]}
        self.assertIn("TIMESTAMPTZ", by_code["timestamp"]["text"])
        self.assertEqual(by_code["timestamp"]["source"], "AliSQL storage/duckdb/ddl_convertor.cc:317-318")
        coll = by_code["collations"]
        self.assertEqual(
            coll["source"],
            "AliSQL storage/duckdb/ddl_convertor.cc:361-367; AliSQL sql/duckdb/duckdb_charset_collation.cc:39-107",
        )
        for phrase in ("_bin and _as_cs become POSIX (binary)", "_ai_ci becomes NOCASE.NOACCENT",
                       "_as_ci becomes NOCASE", "latin1 is stored as utf8mb4",
                       "latin1_bin and latin1_general_cs compare as binary",
                       "other latin1 collations ignore case", "Generated string columns get no collation"):
            self.assertIn(phrase, coll["text"])
        self.assertNotIn("_ai_cs", coll["text"])
        # latin1 converts on AliSQL without a charset blocker and reports collations.
        latin1 = self.predict("mysql", "id INT PRIMARY KEY, v VARCHAR(20) CHARACTER SET latin1")
        self.assertNotIn("charset", self.codes(latin1))
        self.assertIn("collations", self.codes(latin1, "changes"))
        # Generated-only string columns get no COLLATE clause in AliSQL DDL.
        gen_only = self.predict("mysql", "id INT PRIMARY KEY, g VARCHAR(20) AS (CAST(id AS CHAR)) VIRTUAL",
                                {"duckdb_convert_tables_with_generated_columns": "ON"})
        gen_coll = {i["code"]: i for i in gen_only["duckdb"]["changes"]}["collations"]
        self.assertIn("no COLLATE", gen_coll["text"])
        self.assertNotIn("NOCASE.NOACCENT", gen_coll["text"])
        self.assertEqual(gen_coll["source"], "AliSQL storage/duckdb/ddl_convertor.cc:361-367")
        # Binary-only string types and non-TIMESTAMP columns emit neither change.
        binary = self.predict("mysql", "id INT PRIMARY KEY, b BLOB, vb VARBINARY(20), d DATETIME")
        self.assertNotIn("collations", self.codes(binary, "changes"))
        self.assertNotIn("timestamp", self.codes(binary, "changes"))

    def test_decimal_threshold_and_setting(self):
        for engine in BOTH:
            for precision in (38, 39, 65):
                for enabled in ("ON", "OFF"):
                    with self.subTest(engine=engine, precision=precision, enabled=enabled):
                        result = self.predict(engine, "id INT PRIMARY KEY, v DECIMAL(%d,10)" % precision,
                                              {"duckdb_use_double_for_decimal": enabled})
                        changes = [i for i in result["duckdb"]["changes"] if i["code"] == "decimal"]
                        self.assertEqual(bool(changes), precision > 38)
                        if changes:
                            self.assertIn("to DOUBLE" if enabled == "ON" else "to DECIMAL(38,10)",
                                          changes[0]["text"])
        result = self.predict("mariadb", "id INT PRIMARY KEY, v DECIMAL(65,40)",
                              {"duckdb_use_double_for_decimal": "OFF"})
        self.assertIn("DECIMAL(38,38)", str(result["duckdb"]["changes"]))

    def test_sequence_defaults_only_when_called(self):
        for function in ("nextval", "lastval", "setval"):
            with self.subTest(function=function):
                args = "seq, 1" if function == "setval" else "seq"
                result = self.predict("mariadb", "id INT PRIMARY KEY, v BIGINT DEFAULT (%s(%s))" %
                                      (function, args))
                self.assertIn("sequence_default", self.codes(result, "changes"))
                self.assertIn("MariaDB supplies the value", str(result["duckdb"]["changes"]))
        result = self.predict("mariadb", "id INT PRIMARY KEY, v VARCHAR(20) DEFAULT 'nextval(seq)'")
        self.assertNotIn("sequence_default", self.codes(result, "changes"))

    def test_on_update_current_timestamp(self):
        spellings = (
            "ts TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP",
            "ts timestamp NOT NULL DEFAULT current_timestamp() ON UPDATE current_timestamp()",
            "ts DATETIME(6) DEFAULT CURRENT_TIMESTAMP(6) ON UPDATE CURRENT_TIMESTAMP(6)",
            "ts datetime(3) DEFAULT current_timestamp(3) on update current_timestamp(3)",
        )
        for engine in BOTH:
            expected_text = (
                "`ts` keeps ON UPDATE CURRENT_TIMESTAMP in its definition, but DuckDB does not apply it: "
                "the column no longer changes on UPDATE." if engine == "mariadb" else
                "`ts` loses ON UPDATE CURRENT_TIMESTAMP: AliSQL removes it, so the column no longer changes "
                "on UPDATE."
            )
            expected_source = ("lab: MariaDB 11.8.10 plugin 2.0.1" if engine == "mariadb" else
                               "AliSQL sql/duckdb/duckdb_table.cc:74-80")
            for col_def in spellings:
                with self.subTest(engine=engine, col_def=col_def):
                    result = self.predict(engine, "id INT PRIMARY KEY, " + col_def)
                    on_update = [i for i in result["duckdb"]["changes"] if i["code"] == "on_update"]
                    self.assertEqual(len(on_update), 1)
                    self.assertEqual(on_update[0]["text"], expected_text)
                    self.assertEqual(on_update[0]["source"], expected_source)
            # Multiple ON UPDATE columns emit one change per column; columns without it emit none.
            multi = self.predict(engine, "id INT PRIMARY KEY, "
                                         "ts1 TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP, "
                                         "ts2 DATETIME DEFAULT NULL ON UPDATE current_timestamp(3), "
                                         "ts3 TIMESTAMP DEFAULT CURRENT_TIMESTAMP")
            on_update = [i for i in multi["duckdb"]["changes"] if i["code"] == "on_update"]
            self.assertEqual(len(on_update), 2)
            self.assertTrue(on_update[0]["text"].startswith("`ts1` "))
            self.assertTrue(on_update[1]["text"].startswith("`ts2` "))
            # ALTER clauses adding, removing or dropping the ON UPDATE column drive the resulting definition.
            added = self.predict(engine, "id INT PRIMARY KEY",
                                 alter="ADD COLUMN ts DATETIME ON UPDATE CURRENT_TIMESTAMP, ENGINE=DuckDB")
            self.assertEqual(len([i for i in added["duckdb"]["changes"] if i["code"] == "on_update"]), 1)
            stripped = self.predict(engine, "id INT PRIMARY KEY, ts TIMESTAMP ON UPDATE CURRENT_TIMESTAMP",
                                    alter="MODIFY COLUMN ts TIMESTAMP DEFAULT CURRENT_TIMESTAMP, ENGINE=DuckDB")
            self.assertNotIn("on_update", self.codes(stripped, "changes"))
            dropped = self.predict(engine, "id INT PRIMARY KEY, ts TIMESTAMP ON UPDATE CURRENT_TIMESTAMP",
                                   alter="DROP COLUMN ts, ENGINE=DuckDB")
            self.assertNotIn("on_update", self.codes(dropped, "changes"))

    def test_defaults_drive_changes(self):
        result = self.predict("mysql", "id INT PRIMARY KEY AUTO_INCREMENT, v DECIMAL(40,2), "
                              "g INT AS (id + 1) STORED", unread=True)
        self.assertEqual(self.codes(result), set())
        self.assertTrue({"auto_increment", "decimal", "stored_generated"} <= self.codes(result, "changes"))
        result = self.predict("mariadb", "id INT PRIMARY KEY, v DECIMAL(40,2)", unread=True)
        self.assertIn("to DOUBLE", str(result["duckdb"]["changes"]))

    def test_duckdb_fact_requested_before_missing_collation_is_resolved(self):
        ddl = "CREATE TABLE t1 (id INT PRIMARY KEY, v VARCHAR(20)) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4"
        sql = "ALTER TABLE t1 ENGINE=DuckDB, CONVERT TO CHARACTER SET ascii"
        result = aa.predict(sql, ddl, "mariadb", VERSIONS["mariadb"])
        self.assertIn("duckdb_variables", result["needs"])
        self.assertIn("referenced_columns", result["needs"])
        self.assertIn("default_collations", result["needs"])
        self.assertEqual(result["duckdb"], {"blockers": [], "changes": []})
        notes = [n for n in result["notes"] if "resulting table definition" in n]
        self.assertEqual(len(notes), 1)
        self.assertIn("character_set_collations", notes[0])
        self.assertFalse(notes[0].endswith(": collation."))

    def test_unknown_clauses_skip_apply_and_report_clause_reason(self):
        from unittest import mock
        ddl = "CREATE TABLE t1 (id INT PRIMARY KEY, v INT) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4"
        for engine, version in (("mariadb", VERSIONS["mariadb"]), ("mysql", "8.0.44-3")):
            known = {"duckdb_require_primary_key": "ON"} if engine == "mariadb" else {"duckdb_mode": "ON"}
            facts = dict(FACTS[engine], duckdb_variables=known)
            for clause, snippet in (("ENABLE KEYS", "ENABLE/DISABLE KEYS is outside the checked rules"),
                                    ("WITH VALIDATION", "WITH/WITHOUT VALIDATION is outside the checked rules")):
                with self.subTest(engine=engine, clause=clause):
                    with mock.patch.object(aa, "_apply", wraps=aa._apply) as spy_apply, \
                            mock.patch.object(aa, "_duckdb_conversion",
                                              side_effect=AssertionError("_duckdb_conversion must not run")):
                        result = aa.predict("ALTER TABLE t1 ENGINE=DuckDB, " + clause, ddl, engine, version, facts)
                    for call in spy_apply.call_args_list:
                        self.assertFalse(any(c.kind == "unknown" for c in call.args[1]), call.args[1])
                    self.assertFalse(result["predicted"])
                    self.assertEqual(result["duckdb"], {"blockers": [], "changes": []})
                    self.assertIn("DuckDB conversion checks were not run: %s." % snippet, result["notes"])
                    self.assertFalse(any("Clause kind unknown" in n for n in result["notes"]))

    def test_duckdb_independent_of_innodb_gates(self):
        # AliSQL 8.0.44: DuckDB checks run without widening InnoDB 8.4 rules to 8.0.x.
        ddl = "CREATE TABLE t1 (id INT PRIMARY KEY, v INT) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4"
        ali_facts = {"duckdb_variables": {"duckdb_mode": "ON"}}
        ali = aa.predict("ALTER TABLE t1 ADD COLUMN c INT, ADD COLUMN g POINT, ENGINE=DuckDB",
                         ddl, "mysql", "8.0.44-3", ali_facts)
        self.assertFalse(ali["predicted"])
        self.assertIsNone(ali["algorithm"])
        self.assertEqual(ali["clauses"], [])
        self.assertIn("8.4", ali["reason"])
        self.assertEqual(ali["needs"], [])
        self.assertEqual(self.codes(ali), {"geometry"})
        # Plain MySQL and Percona 8.0.44 with duckdb_variables read and no duckdb_mode:
        # only the existing unavailable blocker, no InnoDB algorithm or facts requested.
        for engine in ("mysql", "percona"):
            with self.subTest(plain_8044=engine):
                plain = aa.predict("ALTER TABLE t1 ADD COLUMN c INT, ENGINE=DuckDB",
                                   ddl, engine, "8.0.44", {"duckdb_variables": {}})
                self.assertFalse(plain["predicted"])
                self.assertIsNone(plain["algorithm"])
                self.assertEqual(plain["clauses"], [])
                self.assertEqual(plain["needs"], [])
                self.assertEqual([i["code"] for i in plain["duckdb"]["blockers"]], ["unavailable"])
                self.assertEqual(plain["duckdb"]["changes"], [])
        # Temporary, partitioned, and functional-index tables keep InnoDB unpredicted
        # (no false INSTANT sibling or online COPY) while still reporting DuckDB blockers.
        cases = (
            ("mariadb", VERSIONS["mariadb"], "CREATE TEMPORARY TABLE t1 (id INT PRIMARY KEY) ENGINE=InnoDB",
             {"temporary"}, "Temporary tables are not predicted."),
            ("mariadb", VERSIONS["mariadb"],
             "CREATE TABLE t1 (id INT PRIMARY KEY) ENGINE=InnoDB /*!50100 PARTITION BY HASH(id) PARTITIONS 2 */",
             {"partitioned"}, "Partitioned tables are not predicted."),
            ("mysql", VERSIONS["mysql"],
             "CREATE TABLE t1 (id INT PRIMARY KEY, KEY f ((id + 1))) ENGINE=InnoDB",
             {"functional_index"}, "Tables with functional index parts are not predicted."),
            ("mysql", VERSIONS["mysql"], "CREATE TEMPORARY TABLE t1 (id INT PRIMARY KEY) ENGINE=InnoDB",
             {"temporary"}, "Temporary tables are not predicted."),
        )
        for engine, ver, table_ddl, expected_blockers, expected_reason in cases:
            with self.subTest(engine=engine, reason=expected_reason):
                known = {"duckdb_require_primary_key": "ON"} if engine == "mariadb" else {"duckdb_mode": "ON"}
                facts = dict(FACTS[engine], duckdb_variables=known)
                result = aa.predict("ALTER TABLE t1 ADD COLUMN c INT, ENGINE=DuckDB",
                                    table_ddl, engine, ver, facts)
                self.assertFalse(result["predicted"])
                self.assertIsNone(result["algorithm"])
                self.assertIsNone(result["concurrent_dml"])
                self.assertEqual(result["clauses"], [])
                self.assertEqual(result["reason"], expected_reason)
                self.assertEqual(self.codes(result), expected_blockers)

    def test_sequence_default_changes_in_the_same_alter(self):
        for before, after, expected in (("DEFAULT 1", "SET DEFAULT (nextval(seq))", True),
                                        ("DEFAULT (nextval(seq))", "SET DEFAULT (1 + 2)", False),
                                        ("DEFAULT (nextval(seq))", "DROP DEFAULT", False)):
            with self.subTest(before=before, after=after):
                result = self.predict("mariadb", "id INT PRIMARY KEY, v BIGINT " + before,
                                      alter="ALTER COLUMN v " + after + ", ENGINE=DuckDB")
                self.assertEqual("sequence_default" in self.codes(result, "changes"), expected)

    def test_resulting_definition_and_case_insensitive_target(self):
        for engine in BOTH:
            with self.subTest(engine=engine):
                result = self.predict(engine, "id INT, g POINT", alter="DROP COLUMN g, ADD PRIMARY KEY (id), "
                                      "ENGINE = 'dUcKdB'")
                self.assertEqual(self.codes(result), set())
                result = self.predict(engine, alter="DROP PRIMARY KEY, ENGINE=DuckDB")
                self.assertIn("primary_key", self.codes(result))
                result = self.predict(engine, alter="ADD COLUMN g POINT, ENGINE=DuckDB")
                self.assertIn("geometry", self.codes(result))

    def test_other_alters_and_existing_duckdb_unchanged(self):
        for engine in BOTH:
            for sql in ("ALTER TABLE t1 ENGINE=InnoDB", "ALTER TABLE t1 COMMENT='ENGINE=DuckDB'"):
                with self.subTest(engine=engine, sql=sql):
                    base = aa.predict(sql, small(engine), engine, VERSIONS[engine], FACTS[engine])
                    extra = dict(FACTS[engine], duckdb_variables={})
                    self.assertEqual(base, aa.predict(sql, small(engine), engine, VERSIONS[engine], extra))
                    self.assertNotIn("duckdb", base)
                    self.assertNotIn("duckdb_variables", base["needs"])
            for sql in ("ALTER TABLE t1 ENGINE=DuckDB", "ALTER TABLE t1 ADD COLUMN a INT"):
                for version in ((VERSIONS[engine], "8.0.44-3") if engine == "mysql" else (VERSIONS[engine],)):
                    result = aa.predict(sql, small(engine).replace("InnoDB", "DuckDB"), engine, version)
                    self.assertIn("Only InnoDB tables are predicted", result["reason"])
                    self.assertNotIn("duckdb", result)
        result = aa.predict("ALTER TABLE t1 ADD COLUMN a INT", small("mysql"), "mysql", "8.0.44-3")
        self.assertFalse(result["predicted"])  # The AliSQL exception does not widen InnoDB rules.


class _FakeStep(object):
    def __init__(self, rows=None, error=None, truncated=False, complete=True):
        self.marker = True
        self.entries = [{"type": "rows", "rows": rows or [], "truncated": truncated, "complete": complete}]
        self.errors = [error] if error else []

    def real_errors(self):
        return list(self.errors)


class _FakeSession(object):
    """Just enough of EditorSession for _alter_review: answers helper
    statements from a table of (prefix, rows) pairs."""

    def __init__(self, engine, version, answers):
        self.engine, self.server_version, self.answers = engine, version, answers
        self.run_lock = threading.Lock()
        self.ended = False
        self.sent = []
        # The client character set refresh_state reads (a UTF-8 tab).
        self.client_charset, self.client_charset_stale = "utf8mb4", False

    def _helper(self, sql):
        self.sent.append(sql)
        body = sql
        while body.startswith("/*myflames:"):
            body = body[body.index("*/") + 2:].lstrip()
        for prefix, rows in self.answers:
            if body.startswith(prefix):
                if isinstance(rows, _FakeStep):
                    return rows
                if isinstance(rows, Exception):
                    return _FakeStep(error={"code": 1227, "message": str(rows)})
                return _FakeStep(rows)
        return _FakeStep([])

    def _helper_problem(self, step):
        return step.errors[0]["message"] if step.errors else None

    def _acquire_run_lock(self, timeout=None):
        # EditorInsights waits out a meter poll; no poll runs here.
        return self.run_lock.acquire(False)


class EditorReviewTests(unittest.TestCase):
    """The ALTER review payload carries the prediction (editor_session)."""

    def review(self, engine, sql, answers, version=None):
        session = _FakeSession(engine, version or VERSIONS[engine], answers)
        plan = ed._plan_run({"sql": sql}, None)
        return ed._alter_review(plan, session), session

    def mysql_answers(self, innodb=((0, 0),), refs=()):
        return [
            ("SELECT DATABASE(), @@performance_schema", [["app", "1"]]),
            ("SELECT ENGINE, DATA_LENGTH, INDEX_LENGTH", [["InnoDB", "16384", "32768"]]),
            ("SHOW CREATE TABLE `app`.`t1`", [["t1", MYSQL_BASE]]),
            ("SELECT @@foreign_key_checks", [["1", FACTS["mysql"]["sql_mode"], "16384", "0"]]),
            ("SELECT t.TOTAL_ROW_VERSIONS", [list(r) for r in innodb]),
            ("SELECT DISTINCT REFERENCED_COLUMN_NAME", [[r] for r in refs]),
        ]

    def test_prediction_in_review_payload(self):
        review, session = self.review("mysql", "ALTER TABLE t1 ADD INDEX kd (d)", self.mysql_answers())
        prediction = review["prediction"]
        self.assertTrue(prediction["predicted"], prediction["reason"])
        self.assertEqual(prediction["summary"], "INPLACE, no rebuild")
        self.assertEqual(prediction["clauses"][0]["text"], "ADD INDEX kd (d)")
        self.assertIn(ed.TAG + "SHOW CREATE TABLE `app`.`t1`", session.sent)
        # Only what the prediction needs is read: no InnoDB dictionary row for an index.
        self.assertFalse(any("INNODB_TABLES" in s for s in session.sent))
        # The statement itself is never changed and nothing but reads is sent.
        for sent in session.sent:
            self.assertTrue(sent.startswith("/*myflames:"), sent)
            self.assertRegex(sent.split("*/", 1)[1].lstrip(), r"^(SELECT|SHOW CREATE TABLE) ")

    def test_instant_prediction_reads_innodb_facts_and_drops_inplace_suggestion(self):
        review, session = self.review("mysql", "ALTER TABLE t1 ADD COLUMN x INT", self.mysql_answers())
        self.assertEqual(review["prediction"]["summary"], "INSTANT, metadata only")
        self.assertTrue(any("information_schema.INNODB_TABLES" in s for s in session.sent))
        self.assertIsNone(review["suggestion"])
        self.assertIn("No rewrite offered: the server is predicted to run this ALTER instantly.", review["warnings"])

    def test_unreadable_facts_leave_the_statement_unpredicted(self):
        answers = self.mysql_answers()
        answers[4] = ("SELECT t.TOTAL_ROW_VERSIONS", ConnectorError("Access denied; you need the PROCESS privilege"))
        review, _ = self.review("mysql", "ALTER TABLE t1 ADD COLUMN x INT", answers)
        prediction = review["prediction"]
        self.assertFalse(prediction["predicted"])
        self.assertIn("PROCESS", prediction["reason"])
        # The existing INPLACE suggestion stays for a statement that is not predicted instant.
        self.assertTrue(review["suggestion"].endswith(", ALGORITHM=INPLACE, LOCK=NONE"))

    def test_referenced_columns_read_for_a_rename(self):
        review, session = self.review("mysql", "ALTER TABLE t1 RENAME COLUMN id TO id2", self.mysql_answers(refs=["id"]))
        self.assertEqual(review["prediction"]["summary"], "INPLACE, no rebuild")
        self.assertTrue(any("KEY_COLUMN_USAGE" in s for s in session.sent))
        self.assertTrue(any("cannot see" in n for n in review["prediction"]["notes"]))

    def test_mariadb_review(self):
        answers = [
            ("SELECT DATABASE(), @@performance_schema", [["app", "1"]]),
            ("SELECT ENGINE, DATA_LENGTH, INDEX_LENGTH", [["InnoDB", "16384", "32768"]]),
            ("SHOW CREATE TABLE `app`.`t1`", [["t1", MARIADB_BASE]]),
            ("SELECT @@foreign_key_checks", [["1", FACTS["mariadb"]["sql_mode"], "16384", "1", "add_drop_reorder",
                                              "UTF8_IS_UTF8MB3", "1", "DEFAULT"]]),
            ("SELECT t.SPACE", [["5", "0"]]),
        ]
        review, session = self.review("mariadb", "ALTER TABLE t1 COMMENT = 'x'", answers)
        self.assertEqual(review["prediction"]["summary"], "INSTANT, metadata only", review["prediction"]["reason"])
        self.assertTrue(any("@@alter_algorithm" in s for s in session.sent))
        review, session = self.review("mariadb", "ALTER TABLE t1 COMMENT = 'x'", answers, version="11.8.6-MariaDB")
        self.assertFalse(any("@@alter_algorithm" in s for s in session.sent))

    def test_missing_table_is_not_predicted(self):
        answers = self.mysql_answers()
        answers[2] = ("SHOW CREATE TABLE", ConnectorError("Table 'app.t1' doesn't exist"))
        review, _ = self.review("mysql", "ALTER TABLE t1 ADD INDEX kd (d)", answers)
        self.assertFalse(review["prediction"]["predicted"])
        self.assertIn("SHOW CREATE TABLE failed", review["prediction"]["reason"])

    def test_prediction_errors_never_block_the_review(self):
        from unittest import mock
        with mock.patch.object(ed, "_alter_prediction", side_effect=RuntimeError("boom")):
            review, _ = self.review("mysql", "ALTER TABLE t1 ADD INDEX kd (d)", self.mysql_answers())
        self.assertFalse(review["prediction"]["predicted"])
        self.assertIn("RuntimeError", review["prediction"]["reason"])
        self.assertIn("schema", review)

    def duckdb_answers(self, engine, rows, ddl=None):
        answers = self.mysql_answers()
        if engine == "mariadb":
            answers[2] = ("SHOW CREATE TABLE `app`.`t1`", [["t1", ddl or MARIADB_BASE]])
            answers[3] = ("SELECT @@foreign_key_checks", [["1", FACTS[engine]["sql_mode"], "16384", "1",
                                                           "add_drop_reorder", "UTF8_IS_UTF8MB3", "1", "DEFAULT"]])
        elif ddl is not None:
            answers[2] = ("SHOW CREATE TABLE `app`.`t1`", [["t1", ddl]])
        return answers + [("SHOW GLOBAL VARIABLES LIKE 'duckdb%'", rows)]

    def test_duckdb_global_variables_read_once_and_surfaced(self):
        # Keyless table with a geometry blocker and a secondary index so
        # DuckDB_Require_Primary_Key=OFF genuinely suppresses primary_key while
        # both engines still surface non-empty blockers and changes.
        keyless_ddl = ("CREATE TABLE `t1` (`id` int NOT NULL, `g` point DEFAULT NULL, `a` int DEFAULT NULL, "
                       "KEY `ka` (`a`)) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4")
        for engine in BOTH:
            with self.subTest(engine=engine):
                # SHOW names are normalized and non-duckdb_* names matching
                # LIKE 'duckdb%' are filtered out before the second prediction.
                variables = [["DuckDB_Require_Primary_Key", "OFF"], ["duckdb2", "ON"]]
                if engine == "mysql":
                    variables += [["DUCKDB_MODE", "ON"], ["duckdb_support_auto_increment", "ON"]]
                answers = self.duckdb_answers(engine, variables, ddl=keyless_ddl)
                review, session = self.review(engine, "ALTER TABLE t1 ENGINE=DuckDB", answers,
                                              version="8.0.44-3" if engine == "mysql" else None)
                prediction = review["prediction"]
                self.assertEqual(prediction["algorithm"], "COPY" if engine == "mariadb" else None)
                self.assertEqual(prediction["predicted"], engine == "mariadb")
                self.assertNotIn("duckdb_variables", prediction["needs"])
                self.assertNotIn("primary_key", {i["code"] for i in prediction["duckdb"]["blockers"]})
                self.assertFalse(any("duckdb_require_primary_key=" in n for n in prediction["notes"]))
                reads = [s for s in session.sent if "SHOW GLOBAL VARIABLES" in s]
                self.assertEqual(reads, [ed.TAG + "SHOW GLOBAL VARIABLES LIKE 'duckdb%'"])
                self.assertFalse(any("INNODB_TABLES" in s for s in session.sent))
                self.assertTrue(prediction["duckdb"]["blockers"], prediction["duckdb"])
                self.assertTrue(prediction["duckdb"]["changes"], prediction["duckdb"])
                for blocker in prediction["duckdb"]["blockers"]:
                    self.assertIn("DuckDB will refuse this ALTER: " + blocker["text"], review["warnings"])
                for change in prediction["duckdb"]["changes"]:
                    self.assertIn("On DuckDB: " + change["text"], prediction["notes"])
                for sent in session.sent:
                    self.assertTrue(sent.startswith("/*myflames:"), sent)
                    self.assertRegex(sent.split("*/", 1)[1].lstrip(), r"^(SELECT|SHOW) ")

    def test_duckdb_empty_success_and_disabled_mode_mean_unavailable(self):
        for engine, rows in (("mariadb", []), ("mariadb", [["duckdb2", "ON"]]),
                             ("mysql", []), ("mysql", [["duckdb_mode", "NONE"]])):
            with self.subTest(engine=engine, rows=rows):
                review, _ = self.review(engine, "ALTER TABLE t1 ENGINE=DuckDB", self.duckdb_answers(engine, rows))
                prediction = review["prediction"]
                self.assertEqual([i["code"] for i in prediction["duckdb"]["blockers"]], ["unavailable"])
                self.assertNotIn("duckdb_variables", prediction["needs"])
                self.assertTrue(any(w.startswith("DuckDB will refuse this ALTER:") for w in review["warnings"]))

    def test_duckdb_failed_or_incomplete_read_stays_unknown(self):
        cases = (
            ("error", ConnectorError("Access denied")),
            ("short_row", [["duckdb_mode"]]),
            ("null_value", [["duckdb_mode", None]]),
            ("unrelated_prefix", [["unrelated", "ON"]]),
            ("over_limit", [["duckdb_mode", "ON"]] * 1001),
            ("truncated", _FakeStep([["duckdb_mode", "ON"]], truncated=True)),
            ("incomplete", _FakeStep([["duckdb_mode", "ON"]], complete=False)),
        )
        for engine in BOTH:
            for label, rows in cases:
                with self.subTest(engine=engine, case=label):
                    review, session = self.review(engine, "ALTER TABLE t1 ENGINE=DuckDB",
                                                  self.duckdb_answers(engine, rows))
                    prediction = review["prediction"]
                    self.assertIn("duckdb_variables", prediction["needs"])
                    self.assertNotIn("unavailable", {i["code"] for i in prediction["duckdb"]["blockers"]})
                    self.assertTrue(any("Assumes the DuckDB defaults" in n for n in prediction["notes"]))
                    self.assertEqual(sum("SHOW GLOBAL VARIABLES" in s for s in session.sent), 1)
        # Unread duckdb_* variables on a keyless table must not surface a definite PK refusal warning.
        keyless_ddl = "CREATE TABLE `t1` (`id` int NOT NULL) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4"
        for engine in BOTH:
            with self.subTest(keyless_error=engine):
                review, _ = self.review(engine, "ALTER TABLE t1 ENGINE=DuckDB",
                                        self.duckdb_answers(engine, ConnectorError("Access denied"), ddl=keyless_ddl),
                                        version="8.0.44-3" if engine == "mysql" else None)
                prediction = review["prediction"]
                self.assertNotIn("primary_key", {i["code"] for i in prediction["duckdb"]["blockers"]})
                self.assertFalse(any("DuckDB will refuse this ALTER:" in w for w in review["warnings"]))
                self.assertTrue(any("If duckdb_require_primary_key is ON (the default; this server's setting "
                                    "was not read), DuckDB refuses this table:" in n for n in prediction["notes"]))

    def test_query_lock_rows_rejects_truncated_and_incomplete_entries(self):
        for label, step in (("truncated", _FakeStep([["t1", MYSQL_BASE]], truncated=True)),
                            ("incomplete", _FakeStep([["t1", MYSQL_BASE]], complete=False))):
            with self.subTest(case=label):
                answers = self.mysql_answers()
                answers[2] = ("SHOW CREATE TABLE `app`.`t1`", step)
                review, _ = self.review("mysql", "ALTER TABLE t1 ADD INDEX kd (d)", answers)
                self.assertFalse(review["prediction"]["predicted"])
                self.assertIn("SHOW CREATE TABLE failed", review["prediction"]["reason"])
                self.assertIn("truncated or incomplete", review["prediction"]["reason"])

    def test_mariadb_review_reads_referenced_columns_for_duckdb(self):
        answers = self.duckdb_answers("mariadb", [["duckdb_require_primary_key", "ON"]])
        # lower_case_table_names is not answered (unknown), so the read also
        # returns REF_NAME; an exact `app/t1` match is a definite blocker.
        answers += [("SELECT DISTINCT c.REF_COL_NAME", [["id", "app/t1"]])]
        review, session = self.review("mariadb", "ALTER TABLE t1 ENGINE=DuckDB", answers)
        prediction = review["prediction"]
        self.assertTrue(any("INNODB_SYS_FOREIGN" in s for s in session.sent))
        self.assertIn("referenced_by_foreign_key", {i["code"] for i in prediction["duckdb"]["blockers"]})
        self.assertTrue(any("referencing this table" in w for w in review["warnings"]))
        # Unreadable INNODB_SYS_FOREIGN keeps referenced_columns unknown with a note.
        answers = self.duckdb_answers("mariadb", [["duckdb_require_primary_key", "ON"]])
        answers += [("SELECT DISTINCT c.REF_COL_NAME", ConnectorError("Access denied"))]
        review, _ = self.review("mariadb", "ALTER TABLE t1 ENGINE=DuckDB", answers)
        prediction = review["prediction"]
        self.assertNotIn("referenced_by_foreign_key", {i["code"] for i in prediction["duckdb"]["blockers"]})
        self.assertIn("referenced_columns", prediction["needs"])
        self.assertTrue(any("not checked" in n and "referenced" in n for n in prediction["notes"]))

    def test_mariadb_referenced_columns_case_sensitivity(self):
        foo_ddl = "CREATE TABLE `Foo` (`id` int NOT NULL, PRIMARY KEY (`id`)) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4"

        class CaseAwareSession(_FakeSession):
            def __init__(self, lctn_mode, fk_ref_names, via_existing_facts=False, lctn_error=False, table="Foo"):
                settings_row = ["1", FACTS["mariadb"]["sql_mode"], "16384", "1", "add_drop_reorder",
                                "UTF8_IS_UTF8MB3", "1", "DEFAULT"]
                if via_existing_facts and lctn_mode is not None:
                    settings_row.append(str(lctn_mode))
                answers = [
                    ("SELECT DATABASE(), @@performance_schema", [["app", "1"]]),
                    ("SELECT ENGINE, DATA_LENGTH, INDEX_LENGTH", [["InnoDB", "16384", "32768"]]),
                    ("SHOW CREATE TABLE `app`.`%s`" % table, [[table, foo_ddl.replace("`Foo`", "`%s`" % table)]]),
                    ("SELECT @@foreign_key_checks", [settings_row]),
                    ("SHOW GLOBAL VARIABLES LIKE 'duckdb%'", [["duckdb_require_primary_key", "ON"]]),
                ]
                if not via_existing_facts:
                    if lctn_error:
                        answers.append(("SELECT @@lower_case_table_names", ConnectorError("Access denied")))
                    elif lctn_mode is not None:
                        answers.append(("SELECT @@lower_case_table_names", [[str(lctn_mode)]]))
                super(CaseAwareSession, self).__init__("mariadb", VERSIONS["mariadb"], answers)
                self.fk_ref_names = fk_ref_names

            def _helper(self, sql):
                body = sql
                while body.startswith("/*myflames:"):
                    body = body[body.index("*/") + 2:].lstrip()
                if body.startswith("SELECT DISTINCT c.REF_COL_NAME"):
                    self.sent.append(sql)
                    import re
                    lits = [bytes.fromhex(h).decode("utf-8") for h in re.findall(r"X'([0-9a-fA-F]+)'", body)]
                    if "BINARY f.REF_NAME = BINARY " in body:
                        hits = [ref for ref in self.fk_ref_names if ref in lits]
                    else:
                        # MariaDB INNODB_SYS_FOREIGN.REF_NAME uses utf8mb3_general_ci.
                        lowered = {v.lower() for v in lits}
                        hits = [ref for ref in self.fk_ref_names if ref.lower() in lowered]
                    if body.startswith("SELECT DISTINCT c.REF_COL_NAME, f.REF_NAME"):
                        return _FakeStep([["id", ref] for ref in hits])
                    return _FakeStep([["id"]] if hits else [])
                return super(CaseAwareSession, self)._helper(sql)

        def run_case(lctn_mode, fk_ref_names, **kw):
            session = CaseAwareSession(lctn_mode, fk_ref_names, **kw)
            plan = ed._plan_run({"sql": "ALTER TABLE %s ENGINE=DuckDB" % kw.get("table", "Foo")}, None)
            return ed._alter_review(plan, session), session

        from myflames import locks as _locks
        foo_lit = _locks._lit("app/Foo")
        lower_lit = _locks._lit("app/foo")

        # lower_case_table_names=0: FK on distinct lowercase `foo` must not block `Foo`.
        for via_facts in (True, False):
            with self.subTest(lctn=0, target="foo", via_facts=via_facts):
                review, session = run_case(0, ["app/foo"], via_existing_facts=via_facts)
                fk_queries = [s for s in session.sent if "INNODB_SYS_FOREIGN" in s]
                self.assertEqual(len(fk_queries), 1)
                self.assertIn("BINARY f.REF_NAME = BINARY " + foo_lit, fk_queries[0])
                self.assertNotIn(lower_lit, fk_queries[0])
                self.assertEqual(review["prediction"]["duckdb"]["blockers"], [])
                self.assertFalse(any("DuckDB will refuse this ALTER:" in w for w in review["warnings"]))
                self.assertFalse(any("lower_case_table_names" in n for n in review["prediction"]["notes"]))
                if via_facts:
                    self.assertFalse(any("SELECT @@lower_case_table_names" in s for s in session.sent))
            # FK actually referencing `app/Foo` still blocks on lower_case_table_names=0.
            with self.subTest(lctn=0, target="Foo", via_facts=via_facts):
                review, _ = run_case(0, ["app/Foo"], via_existing_facts=via_facts)
                self.assertEqual([b["code"] for b in review["prediction"]["duckdb"]["blockers"]],
                                 ["referenced_by_foreign_key"])
                self.assertTrue(any("referencing this table" in w for w in review["warnings"]))

        # lower_case_table_names=1 or 2: keeps both names and blocks when `app/foo` is referenced.
        for lctn in (1, 2):
            with self.subTest(lctn=lctn):
                review, session = run_case(lctn, ["app/foo"], via_existing_facts=True)
                fk_queries = [s for s in session.sent if "INNODB_SYS_FOREIGN" in s]
                self.assertIn(foo_lit, fk_queries[0])
                self.assertIn(lower_lit, fk_queries[0])
                self.assertEqual([b["code"] for b in review["prediction"]["duckdb"]["blockers"]],
                                 ["referenced_by_foreign_key"])
                self.assertTrue(any("referencing this table" in w for w in review["warnings"]))

        # Unknown lower_case_table_names: keeps both names, turns a hit into a conditional note.
        for lctn_error in (False, True):
            with self.subTest(lctn=None, error=lctn_error):
                review, session = run_case(None, ["app/foo"], lctn_error=lctn_error)
                fk_queries = [s for s in session.sent if "INNODB_SYS_FOREIGN" in s]
                self.assertIn(foo_lit, fk_queries[0])
                self.assertIn(lower_lit, fk_queries[0])
                self.assertEqual(review["prediction"]["duckdb"]["blockers"], [])
                self.assertFalse(any("DuckDB will refuse this ALTER:" in w for w in review["warnings"]))
                self.assertTrue(any("lower_case_table_names" in n and "ERROR 1217" in n
                                    for n in review["prediction"]["notes"]))
                # A lowercase target matched only by a differently cased REF_NAME
                # (another table on a case-sensitive server) is a note, not a blocker.
                lower, _ = run_case(None, ["app/Foo"], lctn_error=lctn_error, table="foo")
                self.assertEqual(lower["prediction"]["duckdb"]["blockers"], [])
                self.assertTrue(any("lower_case_table_names" in n and "ERROR 1217" in n
                                    for n in lower["prediction"]["notes"]))
                # An exact REF_NAME match blocks whatever the case rules are.
                exact, _ = run_case(None, ["app/Foo"], lctn_error=lctn_error)
                self.assertEqual([b["code"] for b in exact["prediction"]["duckdb"]["blockers"]],
                                 ["referenced_by_foreign_key"])
                # Empty FK result under unknown lower_case_table_names emits neither blocker nor note.
                clean, _ = run_case(None, [], lctn_error=lctn_error)
                self.assertEqual(clean["prediction"]["duckdb"]["blockers"], [])
                self.assertFalse(any("lower_case_table_names" in n for n in clean["prediction"]["notes"]))

    def test_duckdb_read_only_for_conversions(self):
        for engine in BOTH:
            for sql in ("ALTER TABLE t1 ENGINE=InnoDB", "ALTER TABLE t1 COMMENT='ENGINE=DuckDB'"):
                with self.subTest(engine=engine, sql=sql):
                    review, session = self.review(engine, sql, self.duckdb_answers(engine, []))
                    self.assertNotIn("duckdb", review["prediction"])
                    self.assertFalse(any("SHOW GLOBAL VARIABLES" in s for s in session.sent))
            answers = self.duckdb_answers(engine, [])
            ddl = MARIADB_BASE if engine == "mariadb" else MYSQL_BASE
            answers[2] = ("SHOW CREATE TABLE `app`.`t1`", [["t1", ddl.replace("InnoDB", "DuckDB")]])
            review, session = self.review(engine, "ALTER TABLE t1 ENGINE=DuckDB", answers)
            self.assertIn("Only InnoDB tables are predicted", review["prediction"]["reason"])
            self.assertFalse(any("SHOW GLOBAL VARIABLES" in s for s in session.sent))

    def test_duckdb_variables_and_default_collations_fetched_together(self):
        answers = self.duckdb_answers("mariadb", [["duckdb_require_primary_key", "ON"]])
        answers += [("SELECT CHARACTER_SET_NAME, DEFAULT_COLLATE_NAME", [["ascii", "ascii_general_ci"]])]
        review, session = self.review("mariadb", "ALTER TABLE t1 ENGINE=DuckDB, "
                                      "CONVERT TO CHARACTER SET ascii", answers)
        prediction = review["prediction"]
        self.assertNotIn("duckdb_variables", prediction["needs"])
        self.assertNotIn("default_collations", prediction["needs"])
        self.assertTrue(any(i["code"] == "collations" for i in prediction["duckdb"]["changes"]))
        self.assertEqual(sum("SHOW GLOBAL VARIABLES" in s for s in session.sent), 1)


if __name__ == "__main__":
    unittest.main()
