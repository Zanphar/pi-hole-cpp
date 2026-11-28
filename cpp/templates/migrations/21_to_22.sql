.timeout 30000

PRAGMA FOREIGN_KEYS=OFF;

BEGIN TRANSACTION;

/* A device whose vendor service is blocked stops working without protecting
   anything, so these four domains are allowed by default, exactly as a fresh
   database seeds them. The insert runs once per domain: a database that already
   has one keeps its own comment and groups, and a domain the user removes later
   is not put back by running this again. */
INSERT OR IGNORE INTO domainlist (type,domain,enabled,comment) VALUES (0,'honeygain.com',1,'Added by default during install');
INSERT OR IGNORE INTO domainlist (type,domain,enabled,comment) VALUES (0,'earnapp.com',1,'Added by default during install');
INSERT OR IGNORE INTO domainlist (type,domain,enabled,comment) VALUES (0,'bright-sdk.com',1,'Added by default during install');
INSERT OR IGNORE INTO domainlist (type,domain,enabled,comment) VALUES (0,'hola.org',1,'Added by default during install');

INSERT OR IGNORE INTO domainlist_by_group (domainlist_id,group_id)
    SELECT id,0 FROM domainlist
    WHERE type = 0
      AND domain IN ('honeygain.com','earnapp.com','bright-sdk.com','hola.org');

UPDATE "info" SET "value" = '22' WHERE "property" = 'version';

COMMIT;
