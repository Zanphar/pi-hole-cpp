.timeout 30000

PRAGMA FOREIGN_KEYS=OFF;

BEGIN TRANSACTION;

/* The name shown for a client in the query log and on the Clients page. It is
   optional, so existing clients keep answering by their address until a name is
   assigned, and a client without one is still named from its Local DNS Record,
   static DHCP assignment or lease. The column is appended (and added by ALTER
   TABLE here) so gravity_copy.sql's positional INSERT ... SELECT * keeps
   working on both databases. */
ALTER TABLE client ADD COLUMN name TEXT;

UPDATE "info" SET "value" = '23' WHERE "property" = 'version';

COMMIT;
