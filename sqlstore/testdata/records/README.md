# Record corpora

Each directory holds the records one release stored: an SQL dump of a
SQLite database for each way a deployment configures its `DB` (`plain`,
`sealed`, and `bound` to a tenant), and `expected.json`, the fields of
each record as that release read them back. The directory's name is the
release that wrote it.

`TestRecordCorpus` (`../../record_corpus_test.go`) restores each dump,
upgrades its schema and reads every record on every run. It is how a
release shows that it reads what earlier ones stored
([COMPATIBILITY.md](../../../COMPATIBILITY.md)).

Add a release's corpus with
`.gitlab/scripts/record-corpus.sh keep vX.Y.Z`, never by hand: the
release's own code writes it. `v0.111.0` predates the test, so its
corpus was written by running this test's writer in a checkout of that
release.

The sealed records are sealed under a key anyone can derive
(`corpusSealer`), and hold nothing but test values.
