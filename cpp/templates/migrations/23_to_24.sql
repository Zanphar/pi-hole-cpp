.timeout 30000

PRAGMA FOREIGN_KEYS=OFF;

BEGIN TRANSACTION;

/* These four vendor services were seeded as exact allow entries, which cover
   only the hostname itself: a lookup of api.honeygain.com or r.hola.org still
   reached the blocklists and the app stopped working. Each entry is converted
   to the anchored regex the schema ships, so the domain and every host under it
   are allowed and nothing else is: unanchored, the pattern would also allow
   evil-honeygain.com or honeygain.com.tracker.net. Converting in place keeps
   the id, the enabled flag, the comment and the group of the entry, and OR
   REPLACE removes an anchored entry that is already there rather than leaving
   the service listed twice. */
UPDATE OR REPLACE domainlist SET type = 2, domain = '(^|\.)honeygain\.com$'
    WHERE type = 0 AND domain = 'honeygain.com';

UPDATE OR REPLACE domainlist SET type = 2, domain = '(^|\.)earnapp\.com$'
    WHERE type = 0 AND domain = 'earnapp.com';

UPDATE OR REPLACE domainlist SET type = 2, domain = '(^|\.)bright-sdk\.com$'
    WHERE type = 0 AND domain = 'bright-sdk.com';

UPDATE OR REPLACE domainlist SET type = 2, domain = '(^|\.)hola\.org$'
    WHERE type = 0 AND domain = 'hola.org';

/* OR REPLACE drops the group links of an entry it replaced. */
DELETE FROM domainlist_by_group WHERE domainlist_id NOT IN (SELECT id FROM domainlist);

UPDATE "info" SET "value" = '24' WHERE "property" = 'version';

COMMIT;
