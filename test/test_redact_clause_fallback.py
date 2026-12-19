"""Redaction known issues carried from 3.5.2/3.6.0 (B11-B15, B17), closed in 3.7.0.

A last, lexer-independent pass hides the quoted value after a credential
keyword whatever surrounds it. Each LEAKS case kept the secret before.
"""
import time
import unittest

from myflames import dbops

SECRET = "S3cr3t"
LEAKS = {
    "B11 value glued to BY": "ALTER USER u IDENTIFIED BY'S3cr3t'",
    "B11 glued double quote": 'ALTER USER u IDENTIFIED BY"S3cr3t"',
    "B11 glued AS": "CREATE USER u IDENTIFIED WITH caching_sha2_password AS'S3cr3t'",
    "B12 VIA ... OR plugin USING": "ALTER USER u IDENTIFIED VIA unix_socket OR ed25519 USING 'S3cr3t'",
    "B13 commented clause with a line comment": "/* ALTER USER u IDENTIFIED BY -- x\n 'S3cr3t' */ SELECT 1",
    "B13 commented clause with a block comment": "-- ALTER USER u IDENTIFIED /* c */ BY 'S3cr3t'\nSELECT 1",
    "B15 unmatched quote, comment, # in value": "SELECT 'it; ALTER USER u IDENTIFIED BY /* c */ 'S3#cr3t'",
    "B15 SOURCE_PASSWORD with -- in value": "SELECT 'x; CHANGE REPLICATION SOURCE TO SOURCE_PASSWORD = /* c */ 'S3cr3t--y'",
    "B15 SET PASSWORD with #": "SELECT 'x; SET PASSWORD = /* c */ 'S3cr3t#y'",
    "B17 cut credential literal": "ALTER USER u IDENTIFIED BY 'S3cr3t",
}
KEPT = (
    "SELECT a FROM t JOIN u USING (id) WHERE b = 'keep me'",
    "SELECT 'identified by' AS k, 'keep me'",
    "DELETE FROM app_settings WHERE k = 'password=' AND tenant_id = 7",
    "INSERT INTO kv (k, v) VALUES ('db_password =', 'keep me')",
    "SELECT CONVERT(x USING utf8mb4), 'keep me'",
)


class TestClauseFallback(unittest.TestCase):
    def test_known_issue_shapes_hide_the_secret(self):
        for name, sql in LEAKS.items():
            with self.subTest(case=name):
                clean = dbops.redact(sql)
                self.assertNotIn(SECRET, clean.replace("#", "").replace("--y", ""))
                self.assertNotIn("cr3t", clean)
                self.assertIn(dbops.REDACTED, clean)

    def test_text_that_only_names_a_keyword_is_kept(self):
        for sql in KEPT:
            with self.subTest(sql=sql):
                self.assertEqual(dbops.redact(sql), sql)

    def test_the_statement_after_a_hidden_value_is_kept(self):
        self.assertEqual(dbops.redact("ALTER USER u IDENTIFIED BY'S3cr3t'; SELECT 'keep me'"),
                         "ALTER USER u IDENTIFIED BY'[redacted]'; SELECT 'keep me'")

    def test_the_pass_stays_linear_on_hostile_text(self):
        # Many keywords, comments and unclosed quotes: comment ends are looked
        # up, never rescanned per keyword. CPU time, best of a few runs; the
        # ratio catches non-linear growth and the bound (over 4x the time on a
        # developer Mac) a regression back to the quadratic scans.
        def best_cpu(text):
            best = float("inf")
            for _ in range(3):
                started = time.process_time()
                dbops._redact_clause_fallback(text)
                best = min(best, time.process_time() - started)
            return best

        for unit in ("IDENTIFIED BY /*" + "x" * 900 + " ", "USING /* " + "IDENTIFIED " * 80,
                     "PASSWORD = -- " + "y" * 900 + "\n", "IDENTIFIED BY '" + "z" * 50,
                     ("\\n'USING' " * 24) + '";" '):
            with self.subTest(unit=unit[:20]):
                t_25k = best_cpu(unit * (25000 // len(unit)))
                t_100k = best_cpu(unit * (100000 // len(unit)))
                self.assertLess(t_100k, 8.0 * max(t_25k, 0.01), "t25k=%.4fs t100k=%.4fs" % (t_25k, t_100k))
                self.assertLess(t_100k, 2.0, "t100k=%.4fs" % t_100k)




class TestLiteralsEndingInACredentialWord(unittest.TestCase):
    """PW5 (3.7.0): a literal that ends in a credential word opens no value,
    so stored copies keep the text after it."""

    def test_text_after_such_a_literal_is_kept(self):
        for sql in ("SHOW GLOBAL VARIABLES LIKE '%password'; SELECT 1",
                    "SELECT 'my password' AS a, 'b' AS c",
                    "INSERT INTO notes VALUES (1, 'reset the password'); SELECT 1;"):
            with self.subTest(sql=sql):
                self.assertEqual(dbops.redact(sql), sql)

    def test_a_real_credential_after_it_is_still_hidden(self):
        self.assertEqual(dbops.redact("SELECT 'my password'; ALTER USER a IDENTIFIED BY 'x'"),
                         "SELECT 'my password'; ALTER USER a IDENTIFIED BY '[redacted]'")

    def test_secret_variable_values_behind_a_function_are_hidden(self):
        clean = dbops.redact("SET s3_secret_key=UNHEX('S3cr3t)")
        self.assertNotIn("S3cr3t", clean)
        # A statement being built in a string is not an assignment.
        built = "SET @q = CONCAT('SET GLOBAL wsrep_sst_auth = ', QUOTE(@pw))"
        self.assertEqual(dbops.redact(built), built)

    def test_a_saved_draft_round_trips_unchanged(self):
        import os
        import tempfile
        from unittest import mock
        from myflames.workspace_store import validate_session_state
        draft = ("SHOW GLOBAL VARIABLES LIKE '%password';\nSELECT 'reset the password' AS note;\n"
                 "SELECT id FROM t;\nSELECT 2;")
        with tempfile.TemporaryDirectory() as home, \
                mock.patch.dict(os.environ, {"HOME": home, "USERPROFILE": home, "MYFLAMES_SECRET_BACKEND": "vault"}):
            state = validate_session_state({"lab": {"tabs": [{"sql": draft}]}})
        self.assertEqual(state["lab"]["tabs"][0]["sql"], draft)


class TestProseAndSecretForms(unittest.TestCase):
    """Default redact() hides any quoted value after USING (restored base rule);
    only explicit prose=True keeps bare-USING prose intact while still hiding
    auth chains, EXECUTE/OPEN USING lists, USING PASSWORD(...) and echoes."""

    ALWAYS_KEPT = (
        "set to mysql_native_password",
        "('mysql_native_password','caching_sha2_password','sha256_password')",
        "uses the 'mysql_native_password' authentication method",
        "The following users are using the 'mysql_native_password' authentication method",
        "SET @q = CONCAT('ALTER USER u IDENTIFIED VIA ed25519 USING ', QUOTE(@pw))",
        "SELECT 'WITH foo USING' AS label, 'keep me'",
        "ERROR 1064 (42000): You have an error in your SQL syntax near 'USING' at line 1",
        '{"msg": "try\\nUSING the index"}',
        "EXECUTE stmt USING @pw",
        "EXECUTE stmt USING @user, @pw",
        "OPEN c USING @pw",
        "OPEN c USING @user, @pw",
        "SET @q = CONCAT('EXECUTE stmt USING ', QUOTE(@pw))",
        "SELECT 'EXECUTE stmt USING' AS label, 'keep me'",
    )

    PROSE_ONLY_KEPT = (
        ("variable removed at version 8.4.0 is set to mysql_native_password (COMMAND_LINE)., "
         "consider using 'authentication_policy' instead.", "authentication_policy"),
        ("consider using 'authentication_policy' instead.", "authentication_policy"),
        ("consider using 'authentication_policy' instead", "authentication_policy"),
        ('consider using "authentication_policy" instead', "authentication_policy"),
        ('{"description": "consider using \'authentication_policy\' instead."}', "authentication_policy"),
        ("Replace X with foo or bar using 'authentication_policy'", "authentication_policy"),
        ('{"msg": "consider\\nUSING \'authentication_policy\' instead."}', "authentication_policy"),
        ("EXECUTE the plan using 'x'", "'x'"),
        ("Please execute the query plan using 'utf8mb4'", "utf8mb4"),
    )

    def test_prose_and_non_secret_using_stay_intact(self):
        for text in self.ALWAYS_KEPT:
            with self.subTest(kind="always", text=text):
                self.assertEqual(dbops.redact(text), text)
                self.assertEqual(dbops.redact(text, prose=True), text)
        for text, token in self.PROSE_ONLY_KEPT:
            with self.subTest(kind="prose_scoped", text=text):
                # Default redact() restores the base rule: bare USING values are hidden.
                default_out = dbops.redact(text)
                self.assertNotIn(token, default_out)
                self.assertIn(dbops.REDACTED, default_out)
                # Scoped prose=True keeps bare-USING prose readable.
                self.assertEqual(dbops.redact(text, prose=True), text)
        # prose is keyword-only so callers cannot enable it accidentally by position.
        with self.assertRaises(TypeError):
            dbops.redact("consider using 'authentication_policy' instead.", None, True, True)
        # prose=True still hides auth chains, EXECUTE/OPEN USING, USING PASSWORD(...) and echoes.
        for secret_text in (
            "ALTER USER u IDENTIFIED VIA ed25519 USING 'S3cr3t'",
            "EXECUTE stmt USING 'alice', 'S3cr3t'",
            "EXECUTE IMMEDIATE 'SELECT ?' || '' USING 'alice', 'S3cr3t'",
            "EXECUTE IMMEDIATE sys.format_statement('SELECT ?') USING 'S3cr3t'",
            "OPEN c USING 'alice', 'S3cr3t'",
            "OPEN c FOR 'SELECT ?' USING 'alice', 'S3cr3t'",
            "USING PASSWORD('S3cr3t')",
            "ERROR 1064 (42000): ... near 'USING 'S3cr3t'' at line 1",
            # Unquoted credentials: prose mode keeps only quoted values after a
            # bare USING, never the default's unquoted credential fallbacks.
            "Set source_password=S3cr3t on the replica.",
            "CHANGE REPLICATION SOURCE TO SOURCE_PASSWORD=S3cr3t",
            "CREATE USER u IDENTIFIED BY S3cr3t",
            "ALTER USER u IDENTIFIED WITH caching_sha2_password BY S3cr3t",
            "SET GLOBAL wsrep_sst_auth=S3cr3t",
            "wsrep_sst_auth = user:S3cr3t",
        ):
            with self.subTest(kind="prose_still_hides", text=secret_text):
                clean = dbops.redact(secret_text, prose=True)
                self.assertNotIn("S3cr3t", clean, clean)
                self.assertIn(dbops.REDACTED, clean, clean)

    def test_secret_forms_redacted_across_case_plugin_quotes_and_comments(self):
        cases = (
            # IDENTIFIED BY
            "ALTER USER u IDENTIFIED BY 'S3cr3t'",
            "alter user u identified by 'S3cr3t'",
            "Alter User u Identified /* a */ By -- b\n  \"S3cr3t\"",
            "ALTER USER u IDENTIFIED BY'S3cr3t'",
            # IDENTIFIED WITH <plugin> BY / AS
            "CREATE USER u IDENTIFIED WITH caching_sha2_password BY 'S3cr3t'",
            "create user u identified with caching_sha2_password by 'S3cr3t'",
            "Create User u Identified /* a */ With /* b */ `caching_sha2_password` /* c */ By /* d */ 'S3cr3t'",
            "CREATE USER u IDENTIFIED WITH 'caching_sha2_password' BY 'S3cr3t'",
            'CREATE USER u IDENTIFIED WITH "caching_sha2_password" BY "S3cr3t"',
            "PREPARE s FROM 'CREATE USER u IDENTIFIED WITH ''caching_sha2_password'' BY ''S3cr3t'''",
            "CREATE USER u IDENTIFIED WITH mysql_native_password AS 'S3cr3t'",
            "create user u identified with `mysql_native_password` as 'S3cr3t'",
            "Create User u Identified With 'mysql_native_password' /* c */ As /* d */ 'S3cr3t'",
            'CREATE USER u IDENTIFIED WITH "mysql_native_password" AS"S3cr3t"',
            # IDENTIFIED VIA / WITH <plugin> USING (and MariaDB OR chains)
            "ALTER USER u IDENTIFIED VIA ed25519 USING 'S3cr3t'",
            "alter user u identified via ed25519 using 'S3cr3t'",
            "Alter User u Identified /* a */ Via /* b */ `ed25519` /* c */ Using -- d\n  'S3cr3t'",
            "ALTER USER u IDENTIFIED VIA 'ed25519' USING 'S3cr3t'",
            'ALTER USER u IDENTIFIED VIA "ed25519" USING "S3cr3t"',
            "ALTER USER u IDENTIFIED VIA 'ed25519' USING'S3cr3t'",
            "PREPARE s FROM 'ALTER USER u IDENTIFIED VIA ''ed25519'' USING ''S3cr3t'''",
            "ALTER USER u IDENTIFIED WITH ed25519 USING 'S3cr3t'",
            "alter user u identified with `ed25519` /* c */ using /* d */ 'S3cr3t'",
            "Alter User u Identified With 'ed25519' Using'S3cr3t'",
            'ALTER USER u IDENTIFIED WITH "ed25519" USING "S3cr3t"',
            "ALTER USER u IDENTIFIED VIA unix_socket OR ed25519 USING 'S3cr3t'",
            "alter user u identified via 'unix_socket' or 'ed25519' using 'S3cr3t'",
            "Alter User u Identified Via `unix_socket` /* a */ Or /* b */ `ed25519` /* c */ Using /* d */ 'S3cr3t'",
            'ALTER USER u IDENTIFIED VIA "unix_socket" OR "ed25519" USING\'S3cr3t\'',
            "ALTER USER u IDENTIFIED VIA p1 USING @h OR p2 USING 'S3cr3t'",
            "ALTER USER u IDENTIFIED VIA p1 USING '' OR p2 USING 'S3cr3t'",
            "PREPARE s FROM 'ALTER USER u IDENTIFIED VIA ''unix_socket'' OR ''ed25519'' USING ''S3cr3t'''",
            "/* ALTER USER u IDENTIFIED VIA unix_socket OR ed25519 USING -- x\n 'S3cr3t' */ SELECT 1",
            "-- ALTER USER u IDENTIFIED VIA /* c */ 'ed25519' USING 'S3cr3t'\nSELECT 1",
            "ERROR 1064 (42000): ... near 'USING 'S3cr3t'' at line 1",
            "ERROR 1064 (42000): ... near 'OR ed25519 USING 'S3cr3t'' at line 1",
            "ERROR 1064 (42000): ... near 'OR `ed25519` USING 'S3cr3t'' at line 1",
            # USING PASSWORD(...)
            "ALTER USER u IDENTIFIED VIA ed25519 USING PASSWORD('S3cr3t')",
            "alter user u identified via 'ed25519' using password('S3cr3t')",
            "Using /* a */ Password /* b */ ( /* c */ 'S3cr3t' )",
            "USING PASSWORD('S3cr3t')",
            # SET PASSWORD
            "SET PASSWORD = 'S3cr3t'",
            "set password = 'S3cr3t'",
            "Set /* a */ Password /* b */ For 'u'@'h' /* c */ = /* d */ 'S3cr3t'",
            # PASSWORD(...) / OLD_PASSWORD(...) / VALIDATE_PASSWORD_STRENGTH(...)
            "SELECT PASSWORD('S3cr3t')",
            "select password( /* c */ 'S3cr3t' )",
            "Select Old_Password('S3cr3t')",
            "SELECT validate_password_strength('S3cr3t')",
            # MASTER_PASSWORD / SOURCE_PASSWORD / OPTIONS (PASSWORD ...)
            "CHANGE MASTER TO MASTER_PASSWORD = 'S3cr3t'",
            "change master to master_password /* c */ = /* d */ 'S3cr3t'",
            "CHANGE REPLICATION SOURCE TO Source_Password='S3cr3t'",
            "CREATE SERVER s FOREIGN DATA WRAPPER mysql OPTIONS (USER 'r', PASSWORD /* c */ 'S3cr3t')",
            # Quoted CLI --password option
            "mysql --password='S3cr3t'",
            'mysql --PASSWORD="S3cr3t"',
            # URI passwords
            "mysql://admin:S3cr3t@db.example:3306/app",
            "MYSQLX://admin:S3cr3t@db.example:33060/app",
        )
        for sql in cases:
            with self.subTest(sql=sql):
                clean = dbops.redact(sql)
                self.assertNotIn(SECRET, clean)
                self.assertIn(dbops.REDACTED, clean)

    def test_multi_branch_via_or_redacts_every_branch(self):
        for sql in (
            "ALTER USER u IDENTIFIED VIA p1 USING 'SecOne' OR p2 USING 'SecTwo'",
            "ALTER USER u IDENTIFIED VIA 'p1' USING PASSWORD('SecOne') OR `p2` USING 'SecTwo'",
            "ALTER USER u IDENTIFIED VIA p1 USING 'Sec)One' OR p2 USING 'SecTwo'",
        ):
            with self.subTest(sql=sql):
                clean = dbops.redact(sql)
                self.assertNotIn("SecOne", clean)
                self.assertNotIn("Sec)One", clean)
                self.assertNotIn("SecTwo", clean)
                self.assertEqual(clean.count(dbops.REDACTED), 2, clean)

    def test_known_connection_password_redacts_unquoted_cli_flags(self):
        for cmd in ("mysql --password=S3cr3t -u root", "mysql -pS3cr3t -u root"):
            with self.subTest(cmd=cmd):
                clean = dbops.redact(cmd, SECRET)
                self.assertNotIn(SECRET, clean)
                self.assertIn(dbops.REDACTED, clean)

    def test_via_and_with_fallback_stays_linear_on_hostile_text(self):
        for text in (
            "VIA p OR " * 20000 + "p USING 'S3cr3t'",
            "VIA a /* VIA b */ OR " * 10000 + "c USING 'S3cr3t'",
            "VIA/*" * 28000 + "*/" + " " * 200000 + "p USING 'S3cr3t'",
            "WITH/*" * 28000 + "*/" + " " * 200000 + "p USING 'S3cr3t'",
            "VIA p USING/*" * 4600 + "*/" + "'" * 32000,
            "EXECUTE stmt USING 'a', " * 15000 + "'S3cr3t'",
            "EXECUTE IMMEDIATE (" * 15000 + "EXECUTE stmt USING 'S3cr3t'",
            "EXECUTE stmt USING (" * 15000 + "EXECUTE stmt USING 'S3cr3t'",
        ):
            started = time.process_time()
            clean = dbops.redact(text)
            self.assertLess(time.process_time() - started, 2.0, text[:30])
            self.assertNotIn(SECRET, clean)

    def test_second_gate_n2_hostile_inputs_stay_linear(self):
        """N2 abuse cases: all eight hostile inputs from the second security
        gate (plus OPEN and parenthesized variants) scale linearly from n to 4n."""
        bs = "\\"
        cases = (
            ("A1 EXECUTE USING block comment",
             lambda n: "EXECUTE s USING /* " * n + "*/ " + "'a', " * n),
            ("A2 EXECUTE USING line comment",
             lambda n: "EXECUTE s USING -- " * n + "\n" + "'a', " * n),
            ("A3 distinct EXECUTE list starts",
             lambda n: "EXECUTE s USING " + "'a', /* EXECUTE s USING /* */ " * n + "'a'"),
            ("A4 EXECUTE IMMEDIATE string run",
             lambda n: "EXECUTE IMMEDIATE /* " * n + "*/ " + "'a' " * n + "USING 1"),
            ("A5 echo IMMEDIATE branch",
             lambda n: "near 'IMMEDIATE 'q' USING 'x', /* " * n + "*/ " + "'a', " * n),
            ("B1 IDENTIFIED VIA escaped-name backslashes",
             lambda n: "IDENTIFIED VIA /* " * n + "*/ " + bs + "'" + bs * (8 * n)),
            ("B2 redacted OR escaped-name backslashes",
             lambda n: "'[redacted]' OR /* " * n + "*/ " + bs + "'" + bs * (8 * n) + " USING"),
            ("B3 WITH escaped-name backslashes",
             lambda n: "WITH /* " * n + "*/ " + bs + "'" + bs * (8 * n) + " USING"),
            ("OPEN USING block comment",
             lambda n: "OPEN c USING /* " * n + "*/ " + "'a', " * n),
            ("OPEN FOR concat run",
             lambda n: "OPEN c FOR /* " * n + "*/ " + "'a' || " * n + "'a' USING 1"),
            ("EXECUTE IMMEDIATE paren block comment",
             lambda n: "EXECUTE IMMEDIATE (/* " * n + "*/ " + "1 + " * n + "1) USING 1"),
            ("EXECUTE USING paren block comment",
             lambda n: "EXECUTE s USING (/* " * n + "*/ " + "'a' + " * n + "'a')"),
        )
        n = 1000
        for label, make in cases:
            with self.subTest(case=label):
                small = make(n)
                large = make(4 * n)
                t0 = time.process_time()
                dbops.redact(small)
                t_small = time.process_time() - t0
                t1 = time.process_time()
                dbops.redact(large)
                t_large = time.process_time() - t1
                self.assertLess(t_large, 2.0, "%s took %.3fs at 4n" % (label, t_large))
                # Linear scaling gives ~4x; quadratic gives ~16x.
                ratio = t_large / max(t_small, 0.002)
                self.assertLess(
                    ratio, 9.0,
                    "%s non-linear: t(n)=%.4fs, t(4n)=%.4fs, ratio=%.2f" % (label, t_small, t_large, ratio))

    def test_third_gate_n10_hostile_inputs_stay_linear(self):
        """N10 abuse cases: repeated dynamic-expression and parenthesis keywords
        with escaped/doubled quotes (single and double) scale linearly from n to 4n."""
        bs = "\\"
        tail = " USING 'x'"
        cases = (
            ("N10 OPEN c FOR \\'''",
             lambda n: ("OPEN c FOR " + bs + "'''") * n + tail),
            ("N10 EXECUTE IMMEDIATE \\'''",
             lambda n: ("EXECUTE IMMEDIATE " + bs + "'''") * n + tail),
            ("N10 EXECUTE s USING (\\'''",
             lambda n: ("EXECUTE s USING (" + bs + "'''") * n),
            ("N10 OPEN c FOR \\\"\"\" (double quotes)",
             lambda n: ("OPEN c FOR " + bs + '"""') * n + tail),
            ("N10 EXECUTE IMMEDIATE (\\'''",
             lambda n: ("EXECUTE IMMEDIATE (" + bs + "'''") * n + tail),
            ("N10 EXECUTE IMMEDIATE f(\\'''",
             lambda n: ("EXECUTE IMMEDIATE f(" + bs + "'''") * n + tail),
            ("N10 EXECUTE s USING (\\''', )",
             lambda n: "EXECUTE s USING " + (bs + "''', ") * n),
            ("N10 VIA adjacent literals",
             lambda n: "VIA p USING /* " * n + "*/ " + "'a' " * n),
            ("N10 repeated redacted marker glued punctuation",
             lambda n: "[redacted]'$" * n),
            ("N10 repeated redacted marker adjacent quotes",
             lambda n: "'[redacted]' " * n),
        )
        n = 1500
        for label, make in cases:
            with self.subTest(case=label):
                small = make(n)
                large = make(4 * n)
                c0 = time.process_time()
                dbops.redact(small)
                t_small = time.process_time() - c0
                w0 = time.process_time()
                c1 = time.process_time()
                dbops.redact(large)
                t_large = time.process_time() - c1
                wall_large = time.process_time() - w0
                self.assertLess(wall_large, 2.0, "%s took %.3fs wall at 4n" % (label, wall_large))
                # Linear scaling gives ~4x; quadratic gives ~16x.
                ratio = t_large / max(t_small, 0.002)
                self.assertLess(
                    ratio, 9.0,
                    "%s non-linear: t(n)=%.4fs, t(4n)=%.4fs, ratio=%.2f" % (label, t_small, t_large, ratio))

    def test_third_gate_n12_dense_using_under_ceiling(self):
        """N12 abuse cases: 100 KB of repeated USING '',  (default) and
        USING ''  (prose) stay well below the fixed time ceiling."""
        cases = (
            ("N12 default USING '', 100 KB", "USING '', " * 10000, False),
            ("N12 prose USING '' 100 KB", "USING '' " * 11111, True),
            ("N12 default USING \"\", 100 KB", 'USING "", ' * 10000, False),
        )
        for label, text, prose in cases:
            with self.subTest(case=label):
                started = time.process_time()
                dbops.redact(text, prose=prose)
                elapsed = time.process_time() - started
                self.assertLess(
                    elapsed, 1.0,
                    "%s took %.3fs CPU for %d bytes" % (label, elapsed, len(text)))

    def test_second_gate_n3_echo_walk_never_raises_index_error(self):
        """N3 abuse cases: unclosed comments inside near '...' echoes never
        raise IndexError in redact() or abort AuditTrail.complete()."""
        for text in (
            "near '/* USING 'x'",
            "near '-- USING 'x'",
            "near '# USING 'x'",
            "-- near ' # USING'",
        ):
            with self.subTest(text=text):
                out_default = dbops.redact(text)
                out_prose = dbops.redact(text, prose=True)
                self.assertIsInstance(out_default, str)
                self.assertIsInstance(out_prose, str)
                if "'x'" in text:
                    self.assertNotIn("'x'", out_default)

        import json

        class CaptureStore(object):
            def __init__(self):
                self.row = {}
                self.completed = False

            def audit_insert(self, row):
                self.row.update(row)

            def audit_complete(self, _audit_id, fields):
                self.completed = True
                self.row.update(fields)

        typed = "CREATE USER u IDENTIFIED VIA ed25519 --USING 'h4sh-N3TestVal'"
        echo = (
            "You have an error in your SQL syntax; check the manual that corresponds "
            "to your MariaDB server version for the right syntax to use near "
            "'--USING 'h4sh-N3TestVal'' at line 1"
        )
        self.assertNotIn("h4sh-N3TestVal", dbops.redact(echo))
        self.assertIsInstance(dbops.redact(echo, prose=True), str)
        store = CaptureStore()
        trail = dbops.AuditTrail(
            store, "editor_run", "ui",
            connection={"host": "db", "port": 3306, "user": "dba"},
            password="conn-pw-not-in-text",
        )
        trail.attempt([typed])
        trail.complete("error", outcome="error", error=1064, message=echo)
        self.assertTrue(store.completed)
        self.assertEqual(store.row.get("status"), "error")
        stored_sql = json.loads(store.row["statements"])[0]
        self.assertNotIn("h4sh-N3TestVal", stored_sql)
        self.assertNotIn("h4sh-N3TestVal", store.row.get("message") or "")

    def test_second_gate_n1_n5_n6_n7_abuse_cases(self):
        """Every input listed under N1, N5, N6 and N7 in the second security
        gate hides its credentials."""
        cases = (
            # N1: valid MariaDB statements
            ("N1 valid MariaDB executable comment",
             "ALTER USER app@'%' IDENTIFIED VIA unix_socket "
             "/*M!100400 OR mysql_native_password USING '*h4sh-N1A' */",
             ("h4sh-N1A",)),
            ("N1 valid MariaDB multi-line quoted plugin after merged earlier pass",
             "CREATE USER u IDENTIFIED WITH unix_socket USING PASSWORD ( 'pw\\'one' ) "
             'OR caching_sha2_password USING PASSWORD ( "pw#two" ) OR\n'
             '"mysql_native_password" USING \'*h4sh-N1B\'',
             ("pw", "h4sh-N1B")),
            # N1: commented-out links and executable comment forms
            ("N1 /*!100400 comment",
             "ALTER USER app@'%' IDENTIFIED VIA unix_socket "
             "/*!100400 OR mysql_native_password USING '*s3cr3t-N1C' */",
             ("s3cr3t-N1C",)),
            ("N1 /* OR p USING 'h' */",
             "ALTER USER app@'%' IDENTIFIED VIA unix_socket "
             "/* OR mysql_native_password USING '*s3cr3t-N1D' */",
             ("s3cr3t-N1D",)),
            ("N1 -- OR p USING 'h'",
             "ALTER USER app@'%' IDENTIFIED VIA unix_socket\n"
             "  -- OR mysql_native_password USING '*s3cr3t-N1E'\n  REQUIRE SSL",
             ("s3cr3t-N1E",)),
            ("N1 # OR p USING 'h'",
             "ALTER USER app@'%' IDENTIFIED VIA unix_socket\n"
             "  # OR mysql_native_password USING '*s3cr3t-N1F'\n  REQUIRE SSL",
             ("s3cr3t-N1F",)),
            ("N1 /* USING 'h' */",
             "CREATE USER u IDENTIFIED VIA mysql_native_password /* USING '*s3cr3t-N1G' */",
             ("s3cr3t-N1G",)),
            # N1: typing slips
            ("N1 IDENTIFIED USING",
             "CREATE USER u IDENTIFIED USING 's3cr3t-N1H'",
             ("s3cr3t-N1H",)),
            ("N1 IDENTIFIED VIA USING",
             "CREATE USER u IDENTIFIED VIA USING 's3cr3t-N1I'",
             ("s3cr3t-N1I",)),
            ("N1 VIA my-plugin USING",
             "CREATE USER u IDENTIFIED VIA my-plugin USING 's3cr3t-N1J'",
             ("s3cr3t-N1J",)),
            ("N1 VIA a AND b USING",
             "CREATE USER u IDENTIFIED VIA unix_socket AND mysql_native_password USING '*s3cr3t-N1K'",
             ("s3cr3t-N1K",)),
            ("N1 VIA a, b USING",
             "CREATE USER u IDENTIFIED VIA unix_socket, mysql_native_password USING '*s3cr3t-N1L'",
             ("s3cr3t-N1L",)),
            ("N1 IDENTIFIEDVIA p USING",
             "CREATE USER u IDENTIFIEDVIA mysql_native_password USING '*s3cr3t-N1M'",
             ("s3cr3t-N1M",)),
            ("N1 --USING",
             "CREATE USER u IDENTIFIED VIA ed25519 --USING 's3cr3t-N1N'",
             ("s3cr3t-N1N",)),
            ("N1 duplicated plugin name",
             "CREATE USER u IDENTIFIED VIA ed25519 ed25519 USING 's3cr3t-N1O'",
             ("s3cr3t-N1O",)),
            # N1: quoted plugin name ending in a backslash (NO_BACKSLASH_ESCAPES reading)
            ("N1 trailing-backslash plugin with BY",
             "CREATE USER u IDENTIFIED WITH 'p\\' BY 's3cr3t-N1P'",
             ("s3cr3t-N1P",)),
            ("N1 trailing-backslash plugin with USING",
             "CREATE USER u IDENTIFIED VIA 'p\\' USING 's3cr3t-N1Q'",
             ("s3cr3t-N1Q",)),
            ("N1 trailing-backslash plugin with executable comment and BY",
             "ALTER USER 'u'@'%' IDENTIFIED WITH 'p\\' BY /*! 's3cr3t-N1R' */",
             ("s3cr3t-N1R",)),
            ("N1 trailing-backslash double-quoted plugin with AS in executable comment",
             'CREATE USER u IDENTIFIED WITH /*M! "p\\" AS \'s3cr3t-N1S\' */',
             ("s3cr3t-N1S",)),
            ("N1 merged earlier pass leaving star-prefixed hash glued after redacted marker",
             '{"sql": "ALTER USER \'u\'@\'%\' IDENTIFIED WITH \\"ed25519\\" '
             '/*!100400 AS \'QWA1s3cr3t/*z9\' OR \\"ed25519\\" */ OR \\"ed25519\\" '
             'USING \'*QWB2s3cr3t6BB4837EB74329105EE4568DDA7DC67ED2CA2AD9\' ACCOUNT LOCK"}',
             ("QWA1s3cr3t", "QWB2s3cr3t")),
            # N5: escaped \n, \t, \r as gaps between clause tokens
            ("N5 JSON IDENTIFIED\\nBY",
             '{"sql": "CREATE USER u IDENTIFIED\\nBY \'s3cr3t-N5A\'"}',
             ("s3cr3t-N5A",)),
            ("N5 JSON BY\\n'x'",
             '{"sql": "CREATE USER u IDENTIFIED BY\\n\'s3cr3t-N5B\'"}',
             ("s3cr3t-N5B",)),
            ("N5 JSON ed25519\\nUSING 'x'",
             '{"sql": "CREATE USER u IDENTIFIED VIA ed25519\\nUSING \'s3cr3t-N5C\'"}',
             ("s3cr3t-N5C",)),
            ("N5 repr tabs and CRLF gaps",
             "DBError(1064, 'CREATE USER u IDENTIFIED\\r\\nWITH\\t\\'ed25519\\'\\nAS\\n\\'s3cr3t-N5D\\'')",
             ("s3cr3t-N5D",)),
            ("N5 JSON OPTIONS PASSWORD\\n'x'",
             '{"sql": "CREATE SERVER s OPTIONS (PASSWORD\\n\'s3cr3t-N5E\')"}',
             ("s3cr3t-N5E",)),
            ("N5 JSON secret variable with escaped newlines",
             '{"sql": "SET GLOBAL wsrep_sst_auth\\n=\\n\'s3cr3t-N5F\'"}',
             ("s3cr3t-N5F",)),
            # N6: MariaDB 12.3 OPEN ... USING and EXECUTE IMMEDIATE expressions
            ("N6 OPEN c USING single param",
             "CREATE PROCEDURE p() BEGIN DECLARE c CURSOR FOR stmt; "
             "PREPARE stmt FROM 'SELECT id FROM app.api_keys WHERE token = ?'; "
             "OPEN c USING 's3cr3t-N6A'; END",
             ("s3cr3t-N6A",)),
            ("N6 OPEN c USING multi-param and hex",
             "OPEN c USING 'alice-N6', 's3cr3t-N6B', 0x733363723374, @pw",
             ("alice-N6", "s3cr3t-N6B", "733363723374")),
            ("N6 OPEN c FOR '...' USING",
             "BEGIN NOT ATOMIC\n  DECLARE c SYS_REFCURSOR;\n"
             "  OPEN c FOR 'SELECT id FROM app.api_keys WHERE token = ?' USING 's3cr3t-N6C';\n"
             "  CLOSE c;\nEND",
             ("s3cr3t-N6C",)),
            ("N6 OPEN c FOR expr || expr USING multi-param",
             "OPEN c FOR 'SELECT ?' || ' AND ?' USING 'alice-N6', 's3cr3t-N6D'",
             ("alice-N6", "s3cr3t-N6D")),
            ("N6 EXECUTE IMMEDIATE concat || USING",
             "EXECUTE IMMEDIATE 'SELECT id FROM app.api_keys WHERE token = ' || '?' "
             "USING 'alice-N6', 's3cr3t-N6E'",
             ("alice-N6", "s3cr3t-N6E")),
            ("N6 EXECUTE IMMEDIATE schema.func(...) USING",
             "EXECUTE IMMEDIATE sys.format_statement('SELECT ?') USING 'alice-N6', 's3cr3t-N6F'",
             ("alice-N6", "s3cr3t-N6F")),
            # N7: localized echoes, non-chain echoes, repr opener, >4 quotes, >300 chars
            ("N7 German localized echo with double-quoted value",
             'Fehler in der SQL-Syntax. Bitte die korrekte Syntax im Handbuch nachschlagen '
             'bei \'mysql_native_password USING "*h4sh-N7A"\' in Zeile 1',
             ("h4sh-N7A",)),
            ("N7 non-chain echo near AND",
             "You have an error in your SQL syntax; check the manual that corresponds to your "
             "MariaDB server version for the right syntax to use near "
             "'AND mysql_native_password USING '*h4sh-N7B' at line 1",
             ("h4sh-N7B",)),
            ("N7 non-chain echo near comma",
             "You have an error in your SQL syntax; check the manual that corresponds to your "
             "MariaDB server version for the right syntax to use near "
             "', mysql_native_password USING '*h4sh-N7C' at line 1",
             ("h4sh-N7C",)),
            ("N7 non-chain echo near hyphenated plugin",
             "You have an error in your SQL syntax; ... near 'my-plugin USING '*h4sh-N7D'' at line 1",
             ("h4sh-N7D",)),
            ("N7 Python repr escaped echo opener",
             "DBError(1064, 'near \\'AND p USING \\'*h4sh-N7E\\'\\'')",
             ("h4sh-N7E",)),
            ("N7 more than four quoted values before USING",
             "near 'a' 'b' 'c' 'd' 'e' USING '*h4sh-N7F'",
             ("h4sh-N7F",)),
            ("N7 opener more than 300 chars before USING",
             "near '" + "x " * 180 + "USING '*h4sh-N7G''",
             ("h4sh-N7G",)),
        )
        for label, text, secrets in cases:
            with self.subTest(case=label):
                clean = dbops.redact(text)
                for secret in secrets:
                    self.assertNotIn(secret, clean, clean)
                self.assertIn(dbops.REDACTED, clean, clean)
        # User variables in OPEN ... USING stay intact.
        open_mixed = dbops.redact("OPEN c USING @user, 's3cr3t-N6B', @pw")
        self.assertIn("@user", open_mixed)
        self.assertIn("@pw", open_mixed)
        self.assertNotIn("s3cr3t-N6B", open_mixed)

    def test_second_gate_n1_and_n7_never_leak_through_audit_or_history(self):
        """N1 first valid statement, IDENTIFIED USING 'x', and N7 message-only
        echoes leave no secret in audit statements, audit message, or history sql."""
        import json
        import types
        from myflames import editor_session

        class CaptureStore(object):
            def __init__(self):
                self.row = {}

            def audit_insert(self, row):
                self.row.update(row)

            def audit_complete(self, _audit_id, fields):
                self.row.update(fields)

        echo_fmt = (
            "ERROR 1064 (42000) at line 1: You have an error in your SQL syntax; "
            "check the manual that corresponds to your MariaDB server version for "
            "the right syntax to use near '%s' at line 1"
        )
        session = types.SimpleNamespace(
            tab_id="t", profile_id="p", name="n", host="db", port=3306, engine="mariadb")
        snapshot = {
            "error": {"code": 1064},
            "counts": {"statements": 1, "run": 1, "rows": 0, "affected_rows": 0},
            "duration_ms": 1,
            "state": "error",
        }
        statement_cases = (
            ("N1 first valid MariaDB statement",
             "ALTER USER app@'%' IDENTIFIED VIA unix_socket "
             "/*M!100400 OR mysql_native_password USING '*h4sh-N1Valid' */",
             "h4sh-N1Valid"),
            ("N1 IDENTIFIED USING slip",
             "CREATE USER u IDENTIFIED USING 's3cr3t-SlipVal'",
             "s3cr3t-SlipVal"),
        )
        for label, statement, secret in statement_cases:
            with self.subTest(case=label):
                store = CaptureStore()
                trail = dbops.AuditTrail(
                    store, "editor_run", "ui",
                    connection={"host": "db", "port": 3306, "user": "dba"},
                    password="conn-pw-not-in-text",
                )
                trail.attempt([statement])
                trail.complete("error", outcome="error", error=1064, message=echo_fmt % statement[-80:])
                stored_statements = json.loads(store.row["statements"])[0]
                stored_message = store.row.get("message") or ""
                run = types.SimpleNamespace(
                    sql_text=statement, started_at="2026-12-06T00:00:00Z", kind="run", scope="all")
                history_sql = editor_session.history_entry(
                    run, snapshot, session, "conn-pw-not-in-text")["sql"]
                self.assertNotIn(secret, stored_statements)
                self.assertNotIn(secret, stored_message)
                self.assertNotIn(secret, history_sql)
                self.assertIn(dbops.REDACTED, stored_statements)
                self.assertIn(dbops.REDACTED, history_sql)

        message_cases = (
            ("N7 German message-only audit row",
             'Fehler in der SQL-Syntax. Bitte die korrekte Syntax im Handbuch nachschlagen '
             'bei \'mysql_native_password USING "*h4sh-N7Msg1"\' in Zeile 1',
             "h4sh-N7Msg1"),
            ("N7 near AND message-only audit row",
             "You have an error in your SQL syntax; check the manual that corresponds to your "
             "MariaDB server version for the right syntax to use near "
             "'AND mysql_native_password USING '*h4sh-N7Msg2' at line 1",
             "h4sh-N7Msg2"),
        )
        for label, message, secret in message_cases:
            with self.subTest(case=label):
                store = CaptureStore()
                trail = dbops.AuditTrail(
                    store, "editor_run", "ui",
                    connection={"host": "db", "port": 3306, "user": "dba"},
                    password="conn-pw-not-in-text",
                )
                trail.attempt(["SELECT 1"])
                trail.complete("error", outcome="error", error=1064, message=message)
                stored_message = store.row.get("message") or ""
                self.assertNotIn(secret, stored_message)
                self.assertIn(dbops.REDACTED, stored_message)

    def test_security_gate_abuse_cases_f1_to_f4_and_p1(self):
        """Every leaking input from the security gate for F1, F2, F3, F4 and P1
        hides its credential values."""
        cases = (
            # F1: MariaDB WITH ... OR chains and AS branches
            ("F1 WITH unix_socket OR",
             "CREATE USER app@'%' IDENTIFIED WITH unix_socket OR mysql_native_password USING '*s3cr3t-XYZ'",
             ("s3cr3t-XYZ",)),
            ("F1 WITH ed25519 USING OR",
             "ALTER USER app@'%' IDENTIFIED WITH ed25519 USING 'pubkey-h4sh' "
             "OR mysql_native_password USING '*s3cr3t-XYZ'",
             ("pubkey-h4sh", "s3cr3t-XYZ")),
            ("F1 VIA pam AS OR",
             "ALTER USER app@'%' IDENTIFIED VIA pam AS 'mariadb' OR mysql_native_password USING '*s3cr3t-XYZ'",
             ("mariadb", "s3cr3t-XYZ")),
            ("F1 GRANT WITH OR",
             "GRANT USAGE ON *.* TO app@'%' IDENTIFIED WITH mysql_native_password USING '*h4sh-AAA' "
             "OR ed25519 USING 's3cr3t-XYZ' WITH GRANT OPTION",
             ("h4sh-AAA", "s3cr3t-XYZ")),
            # F2: routines and functions named *_password(
            ("F2 CALL rotate_password",
             "CALL admin.rotate_password('s3cr3t-XYZ')",
             ("s3cr3t-XYZ",)),
            ("F2 SELECT verify_password",
             "SELECT app.verify_password('s3cr3t-XYZ')",
             ("s3cr3t-XYZ",)),
            ("F2 CACHING_SHA2_PASSWORD call",
             "UPDATE mysql_users SET password = CACHING_SHA2_PASSWORD('s3cr3t-XYZ') WHERE username='u'",
             ("s3cr3t-XYZ",)),
            # F3: prefixed *_PASSWORD without '='
            ("F3 MASTER_PASSWORD without =",
             "CHANGE MASTER TO MASTER_HOST='h', MASTER_PASSWORD 's3cr3t-XYZ'",
             ("s3cr3t-XYZ",)),
            ("F3 glued SOURCE_PASSWORD",
             "CHANGE REPLICATION SOURCE TO SOURCE_PASSWORD's3cr3t-XYZ'",
             ("s3cr3t-XYZ",)),
            ("F3 CLI --admin_password without =",
             "backup-tool --admin_password 's3cr3t-XYZ' --host db1",
             ("s3cr3t-XYZ",)),
            # F4: server syntax-error echoes (English mid-chain, OR continuation, localized)
            ("F4 near USING OR continuation",
             "... near 'USING '*h4sh-AAA' OR mysql_native_password USING '*s3cr3t-XYZ'' at line 1",
             ("h4sh-AAA", "s3cr3t-XYZ")),
            ("F4 near plugin USING",
             "... near 'ed25519 USING 's3cr3t-XYZ'' at line 1",
             ("s3cr3t-XYZ",)),
            ("F4 near OR plugin USING OR continuation",
             "... near 'OR pam USING 'svc-h4sh' OR mysql_native_password USING '*s3cr3t-XYZ'' at line 1",
             ("svc-h4sh", "s3cr3t-XYZ")),
            ("F4 German bei USING",
             "ERROR 1064 (42000): ... bei 'USING 's3cr3t-XYZ'' in Zeile 1",
             ("s3cr3t-XYZ",)),
            ("F4 German bei plugin USING",
             "ERROR 1064 (42000): ... bei 'ed25519 USING 's3cr3t-XYZ'' in Zeile 1",
             ("s3cr3t-XYZ",)),
            ("F4 German bei OR plugin USING OR continuation",
             "ERROR 1064 (42000): ... bei 'OR pam USING 'svc-h4sh' "
             "OR mysql_native_password USING '*s3cr3t-XYZ'' in Zeile 1",
             ("svc-h4sh", "s3cr3t-XYZ")),
            ("F4 Chinese localized echo",
             "ERROR 1064 (42000): ... 附近'USING 's3cr3t-XYZ''在第1行",
             ("s3cr3t-XYZ",)),
            # F6 password cases closed by F2/F3 reverts
            ("F6 escaped newline before PASSWORD(",
             '{"sql": "SET PASSWORD FOR u =\\nPASSWORD(\'s3cr3t-XYZ\')"}',
             ("s3cr3t-XYZ",)),
            ("F6 escaped tab before PASSWORD 'x'",
             '{"sql": "CREATE SERVER s FOREIGN DATA WRAPPER mysql OPTIONS '
             '(\\n\\tUSER \'r\',\\n\\tPASSWORD \'s3cr3t-XYZ\')"}',
             ("s3cr3t-XYZ",)),
            # P1: IDENTIFIED VIA|WITH plugin AS '*hash'
            ("P1 IDENTIFIED VIA AS",
             "CREATE USER u IDENTIFIED VIA mysql_native_password AS '*s3cr3t-XYZ'",
             ("s3cr3t-XYZ",)),
            ("P1 fixture IDENTIFIED WITH quoted plugin AS hash",
             "CREATE USER 'acct_app'@'%' IDENTIFIED WITH 'mysql_native_password' "
             "AS '*53940BF54950A9032C500AC5A03C99EEF2299E50' REQUIRE NONE",
             ("53940BF54950A9032C500AC5A03C99EEF2299E50",)),
        )
        for label, text, secrets in cases:
            with self.subTest(case=label):
                clean = dbops.redact(text)
                for secret in secrets:
                    self.assertNotIn(secret, clean, clean)
                self.assertIn(dbops.REDACTED, clean, clean)

    def test_security_gate_abuse_cases_f5_f6_p2_and_f7(self):
        """Every leaking input from F5 (EXECUTE ... USING), F6/P2 (escaped
        \\n/\\t/\\r before keywords) and F7 (quoted plugins with quotes, repr
        escaped quotes, empty glued USING''/**/OR) hides every credential."""
        cases = (
            # F5: MariaDB EXECUTE ... USING literal parameters
            ("F5 EXECUTE IMMEDIATE multi-param",
             "EXECUTE IMMEDIATE 'SET PASSWORD = PASSWORD(?)' USING 'a', 's3cr3t'",
             ("'a'", "s3cr3t"),
             ("'SET PASSWORD = PASSWORD(?)'",)),
            ("F5 EXECUTE IMMEDIATE single param",
             "EXECUTE IMMEDIATE 'SET PASSWORD = PASSWORD(?)' USING 's3cr3t-XYZ'",
             ("s3cr3t-XYZ",),
             ("'SET PASSWORD = PASSWORD(?)'",)),
            ("F5 EXECUTE stmt multi-param",
             "EXECUTE stmt USING 'alice', 's3cr3t'",
             ("alice", "s3cr3t"),
             ("EXECUTE stmt USING",)),
            ("F5 EXECUTE stmt mixed user variable and literals",
             "EXECUTE stmt USING @user, 's3cr3t', @pw, 'tok2'",
             ("s3cr3t", "tok2"),
             ("@user", "@pw")),
            ("F5 EXECUTE stmt hex and bit literals plus user variable",
             "EXECUTE stmt USING 0x733363723374, X'41424344', b'01010101', "
             "0b10101010, _binary 's3cr3t', N's2val', @pw",
             ("733363723374", "41424344", "01010101", "10101010", "s3cr3t", "s2val"),
             ("@pw",)),
            ("F5 EXECUTE stmt trailing statement preserved",
             "EXECUTE stmt USING 'alice', 's3cr3t'; SELECT 'keep me'",
             ("alice", "s3cr3t"),
             ("SELECT 'keep me'",)),
            ("F5 EXECUTE IMMEDIATE dynamic PREPARE doubled quotes",
             "PREPARE s FROM 'EXECUTE IMMEDIATE ''SET PASSWORD = PASSWORD(?)'' USING ''a'', ''s3cr3t'''",
             ("s3cr3t",),
             ()),
            ("F5 EXECUTE IMMEDIATE echoed after EXECUTE",
             "ERROR 1064 (42000): ... near 'IMMEDIATE 'ALTER USER u IDENTIFIED BY ?' "
             "USING 'alice', 's3cr3t'' at line 1",
             ("alice", "s3cr3t"),
             ()),
            ("F5 EXECUTE stmt wrapped expression",
             "EXECUTE stmt USING UNHEX('733363723374'), @pw, 's3cr3t'",
             ("733363723374", "s3cr3t"),
             ("@pw",)),
            # F6 and P2: escaped \n, \t, \r directly before keywords in JSON / repr
            ("F6 escaped newline before PASSWORD(",
             '{"sql": "SET PASSWORD FOR u =\\nPASSWORD(\'s3cr3t\')"}',
             ("s3cr3t",),
             ()),
            ("F6 escaped tab before OPTIONS PASSWORD",
             'OPTIONS (\\n\\tUSER \'r\',\\n\\tPASSWORD \'s3cr3t\')',
             ("s3cr3t",),
             ()),
            ("P2 escaped newline before IDENTIFIED",
             '{"sql": "CREATE USER u\\nIDENTIFIED BY \'s3cr3t\'"}',
             ("s3cr3t",),
             ()),
            ("P2 escaped CR before IDENTIFIED",
             '{"sql": "CREATE USER u\\rIDENTIFIED BY \'s3cr3t\'"}',
             ("s3cr3t",),
             ()),
            ("P2 escaped tab before IDENTIFIED",
             '{"sql": "CREATE USER u\\tIDENTIFIED BY \'s3cr3t\'"}',
             ("s3cr3t",),
             ()),
            ("F6 escaped newline before VIA",
             '{"sql": "CREATE USER u IDENTIFIED\\nVIA ed25519 USING \'s3cr3t\'"}',
             ("s3cr3t",),
             ()),
            ("F6 escaped newline before SET PASSWORD",
             '{"sql": "SELECT 1;\\nSET PASSWORD FOR u = \'s3cr3t\'"}',
             ("s3cr3t",),
             ()),
            ("F6 escaped newline before EXECUTE",
             '{"sql": "SELECT 1;\\nEXECUTE stmt USING \'alice\', \'s3cr3t\'"}',
             ("alice", "s3cr3t"),
             ()),
            ("F6 escaped newline before secret variable",
             '{"sql": "SET GLOBAL\\nwsrep_sst_auth = \'s3cr3t\'"}',
             ("s3cr3t",),
             ()),
            ("F6 escaped newline before VALIDATE_PASSWORD_STRENGTH",
             '{"sql": "SELECT\\nVALIDATE_PASSWORD_STRENGTH(\'s3cr3t\')"}',
             ("s3cr3t",),
             ()),
            ("F6 escaped newline before REPLACE",
             '{"sql": "ALTER USER u IDENTIFIED BY \'oldpw\'\\nREPLACE \'s3cr3t\'"}',
             ("oldpw", "s3cr3t"),
             ()),
            # F7: quoted plugin names with quotes, repr escaped quotes, empty glued USING''
            ("F7 doubled single quote inside plugin name",
             "CREATE USER u IDENTIFIED VIA 'p''q' USING 's3cr3t'",
             ("s3cr3t",),
             ()),
            ("F7 doubled double quote inside plugin name",
             'CREATE USER u IDENTIFIED WITH "p""q" USING \'s3cr3t\'',
             ("s3cr3t",),
             ()),
            ("F7 doubled backtick inside plugin name",
             "CREATE USER u IDENTIFIED VIA `p``q` USING 's3cr3t'",
             ("s3cr3t",),
             ()),
            ("F7 backslash-escaped quote inside plugin name",
             "CREATE USER u IDENTIFIED VIA 'p\\'q' USING 's3cr3t'",
             ("s3cr3t",),
             ()),
            ("F7 Python repr backslash-escaped plugin and double-quoted value",
             'DBError(1064, \'ALTER USER u IDENTIFIED VIA \\\'ed25519\\\' USING "s3cr3t"\')',
             ("s3cr3t",),
             ()),
            ("F7 Python repr OR chain with escaped plugin and escaped value",
             "DBError(1064, 'ALTER USER u IDENTIFIED VIA unix_socket OR \\'ed25519\\' USING \\'s3cr3t\\'')",
             ("s3cr3t",),
             ()),
            ("F7 empty glued USING''/**/OR with doubled quote in next value",
             "CREATE USER u IDENTIFIED VIA a USING''/**/OR b USING 'h4''s3cr3t'",
             ("h4", "s3cr3t"),
             ()),
            ("F7 empty glued USING''/* c */OR with doubled quote",
             "CREATE USER u IDENTIFIED VIA a USING''/* c */OR b USING 'h4''s3cr3t'",
             ("h4", "s3cr3t"),
             ()),
            ("F7 empty glued USING''-- c\\nOR with doubled quote",
             "CREATE USER u IDENTIFIED VIA a USING''-- c\nOR b USING 'h4''s3cr3t'",
             ("h4", "s3cr3t"),
             ()),
            ("F7 empty glued AS''/**/OR with doubled quote",
             "CREATE USER u IDENTIFIED VIA a AS''/**/OR b USING 'h4''s3cr3t'",
             ("h4", "s3cr3t"),
             ()),
            ("Echo sliced at '(' before OR plugin USING",
             "ERROR 1064 (42000): ... near '('s3cr3t-ONE9') OR ed25519 USING 's3cr3t-TWO8'' at line 1",
             ("s3cr3t-TWO8",),
             ()),
        )
        for label, text, secrets, kept in cases:
            with self.subTest(case=label):
                clean = dbops.redact(text)
                for secret in secrets:
                    self.assertNotIn(secret, clean, clean)
                for keep in kept:
                    self.assertIn(keep, clean, clean)
                self.assertIn(dbops.REDACTED, clean, clean)

    def test_f1_chains_never_leak_into_audit_or_query_history(self):
        """F1 second and third inputs leave no credential in audit statements,
        audit message, or Query history sql."""
        import json
        import types
        from myflames import editor_session

        class CaptureStore(object):
            def __init__(self):
                self.row = {}

            def audit_insert(self, row):
                self.row.update(row)

            def audit_complete(self, _audit_id, fields):
                self.row.update(fields)

        echo = (
            "ERROR 1064 (42000) at line 1: You have an error in your SQL syntax; "
            "check the manual that corresponds to your MySQL server version for the "
            "right syntax to use near '%s' at line 1"
        )
        cases = (
            ("F1 #2 WITH ... OR chain",
             "ALTER USER app@'%' IDENTIFIED WITH ed25519 USING 'pubkey-h4sh' "
             "OR mysql_native_password USING '*s3cr3t-XYZ'",
             ("pubkey-h4sh", "s3cr3t-XYZ")),
            ("F1 #3 VIA ... AS ... OR ... USING",
             "ALTER USER app@'%' IDENTIFIED VIA pam AS 'mariadb' "
             "OR mysql_native_password USING '*s3cr3t-XYZ'",
             ("mariadb", "s3cr3t-XYZ")),
        )
        session = types.SimpleNamespace(
            tab_id="t", profile_id="p", name="n", host="db", port=3306, engine="mariadb")
        snapshot = {
            "error": {"code": 1064},
            "counts": {"statements": 1, "run": 1, "rows": 0, "affected_rows": 0},
            "duration_ms": 1,
            "state": "error",
        }
        for label, statement, secrets in cases:
            with self.subTest(case=label):
                store = CaptureStore()
                trail = dbops.AuditTrail(
                    store, "editor_run", "ui",
                    connection={"host": "db", "port": 3306, "user": "dba"},
                    password="conn-pw-not-in-text",
                )
                trail.attempt([statement])
                trail.complete("error", outcome="error", error=1064, message=echo % statement[40:120])
                stored_statements = json.loads(store.row["statements"])[0]
                stored_message = store.row.get("message") or ""
                run = types.SimpleNamespace(
                    sql_text=statement, started_at="2026-12-06T00:00:00Z", kind="run", scope="all")
                history_sql = editor_session.history_entry(
                    run, snapshot, session, "conn-pw-not-in-text")["sql"]
                for secret in secrets:
                    self.assertNotIn(secret, stored_statements)
                    self.assertNotIn(secret, stored_message)
                    self.assertNotIn(secret, history_sql)
                self.assertIn(dbops.REDACTED, stored_statements)
                self.assertIn(dbops.REDACTED, history_sql)
                self.assertIn(dbops.CREDENTIAL_MESSAGE_OMITTED, stored_message)

    def test_third_gate_n9_and_variants_abuse_cases(self):
        """Every N9 input and variant from the third security gate hides its
        credentials through redact(), audit, Query history, and session state."""
        import json
        import types
        from myflames import editor_session, workspace_store

        class CaptureStore(object):
            def __init__(self):
                self.row = {}

            def audit_insert(self, row):
                self.row.update(row)

            def audit_complete(self, _audit_id, fields):
                self.row.update(fields)

        n9_statements = (
            ("N9 #1 PREPARE CALL change_password #",
             "PREPARE s FROM 'CALL change_password(''#Pw-s3cr3t-A'')';\n"
             "EXECUTE s;\nDEALLOCATE PREPARE s;",
             ("s3cr3t-A",)),
            ("N9 #2 EXECUTE IMMEDIATE glued BY #",
             "EXECUTE IMMEDIATE 'ALTER USER app@''%'' IDENTIFIED BY''#Pw-s3cr3t-A''';\n"
             "FLUSH PRIVILEGES;",
             ("s3cr3t-A",)),
            ("N9 #3 EXECUTE IMMEDIATE VIA OR USING --",
             "EXECUTE IMMEDIATE 'CREATE USER app@''%'' IDENTIFIED VIA unix_socket "
             "OR mysql_native_password USING ''--s3cr3t-A''';\nSELECT 1;",
             ("s3cr3t-A",)),
            ("N9 #4 SET @q CACHING_SHA2_PASSWORD #",
             "SET @q = 'UPDATE mysql_users SET password = "
             "CACHING_SHA2_PASSWORD(''#Pw-s3cr3t-A'') WHERE username = ''app''';\n"
             "PREPARE s FROM @q;\nEXECUTE s;",
             ("s3cr3t-A",)),
            ("N9 #5 CREATE PROCEDURE glued REPLACE #",
             "CREATE PROCEDURE rotate()\nBEGIN\n"
             "  EXECUTE IMMEDIATE 'ALTER USER app@''%'' IDENTIFIED BY RANDOM PASSWORD "
             "REPLACE''#Pw-s3cr3t-A''';\n  SELECT 'ok';\nEND",
             ("s3cr3t-A",)),
            ("N9 #6 PREPARE EXECUTE IMMEDIATE USING /*x*/",
             "PREPARE s FROM 'EXECUTE IMMEDIATE ''SET PASSWORD = PASSWORD(?)'' "
             "USING ''/*x*/s3cr3t-A''';\nEXECUTE s; /* done */",
             ("s3cr3t-A",)),
            ("N9 #7 PREPARE double-quoted check_password #",
             'PREPARE s FROM "SELECT sys.check_password(""#Pw-s3cr3t-A"")";\nEXECUTE s;',
             ("s3cr3t-A",)),
        )
        echo_fmt = (
            "ERROR 1064 (42000) at line 1: You have an error in your SQL syntax; "
            "check the manual that corresponds to your MariaDB server version for "
            "the right syntax to use near '%s' at line 1"
        )
        session = types.SimpleNamespace(
            tab_id="t", profile_id="p", name="n", host="db", port=3306, engine="mariadb")
        snapshot = {
            "error": {"code": 1064},
            "counts": {"statements": 1, "run": 1, "rows": 0, "affected_rows": 0},
            "duration_ms": 1,
            "state": "error",
        }
        for label, stmt, secrets in n9_statements:
            with self.subTest(case=label):
                clean = dbops.redact(stmt)
                for secret in secrets:
                    self.assertNotIn(secret, clean, clean)
                self.assertIn(dbops.REDACTED, clean, clean)

                store = CaptureStore()
                trail = dbops.AuditTrail(
                    store, "editor_run", "ui",
                    connection={"host": "db", "port": 3306, "user": "dba"},
                    password="conn-pw-not-in-text",
                )
                trail.attempt([stmt])
                trail.complete("error", outcome="error", error=1064, message=echo_fmt % stmt[-80:])
                stored_sql = json.loads(store.row["statements"])[0]
                stored_msg = store.row.get("message") or ""
                run = types.SimpleNamespace(
                    sql_text=stmt, started_at="2026-12-08T00:00:00Z", kind="run", scope="all")
                history_sql = editor_session.history_entry(
                    run, snapshot, session, "conn-pw-not-in-text")["sql"]
                state_json = json.dumps(workspace_store.validate_session_state(
                    {"tabs": [{"id": "1", "name": "Query 1", "sql": stmt, "parameters": "{}"}]}))
                for secret in secrets:
                    self.assertNotIn(secret, stored_sql, stored_sql)
                    self.assertNotIn(secret, stored_msg, stored_msg)
                    self.assertNotIn(secret, history_sql, history_sql)
                    self.assertNotIn(secret, state_json, state_json)

        extra_cases = (
            ("N9 extra x USING adjacent comment literal",
             "x USING ''/**/'s3cr3t-N9X'", ("s3cr3t-N9X",)),
            ("N9 extra JSON EXECUTE USING escaped newline",
             '{"sql": "EXECUTE s USING \'\'\\n\'s3cr3t-N9J\'"}', ("s3cr3t-N9J",)),
            ("N9 variant 1 EXECUTE USING adjacent literals",
             "EXECUTE stmt USING ''/**/ 's3cr3t-N9V1'", ("s3cr3t-N9V1",)),
            ("N9 variant 1b EXECUTE USING multi adjacent literals",
             "EXECUTE stmt USING 'a' 's3cr3t-N9V1A', 'b' 's3cr3t-N9V1B'",
             ("s3cr3t-N9V1A", "s3cr3t-N9V1B")),
            ("N9 variant 1c IDENTIFIED BY multi adjacent literals",
             "ALTER USER u IDENTIFIED BY 'a' 'b' 's3cr3t-N9V1C'",
             ("s3cr3t-N9V1C",)),
            ("N9 variant 2 phantom escaped newline",
             "'IDENTIFIED BY'\\n\"s3cr3t-N9V2\"", ("s3cr3t-N9V2",)),
            ("N9 variant 3 clone_password doubled $",
             "clone_password := ''$s3cr3t-N9V3''", ("s3cr3t-N9V3",)),
            ("N9 variant 3b clone_password doubled non-ascii",
             "clone_password := ''és3cr3t-N9V3B''", ("s3cr3t-N9V3B",)),
            ("N9 variant 4 VIA escaped plugin adjacent double quote",
             'VIA \'p\\\' USING \'p\\\' "s3cr3t-N9V4"', ("s3cr3t-N9V4",)),
            ("F7 control empty glued USING/**/OR still hidden",
             "CREATE USER u IDENTIFIED VIA a USING''/**/OR b USING 'h4''s3cr3t-F7'",
             ("h4", "s3cr3t-F7")),
        )
        for label, text, secrets in extra_cases:
            with self.subTest(case=label):
                clean = dbops.redact(text)
                for secret in secrets:
                    self.assertNotIn(secret, clean, clean)
                self.assertIn(dbops.REDACTED, clean, clean)


if __name__ == "__main__":
    unittest.main()
