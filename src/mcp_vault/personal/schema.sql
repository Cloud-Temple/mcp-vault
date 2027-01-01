-- Exécuté une fois par l'action opérateur `personal-schema-init`, sous le rôle owner.
-- Schéma distinct de vault_metadata, dont le contenu exact est vérifié à chaque connexion.
CREATE SCHEMA vault_personal;
CREATE TABLE vault_personal.meta (
 instance_id text PRIMARY KEY, schema_version integer NOT NULL CHECK(schema_version=1),
 epoch uuid NOT NULL, withdrawals bigint NOT NULL DEFAULT 0 CHECK(withdrawals>=0)
);
CREATE TABLE vault_personal.orgs (
 instance_id text NOT NULL, org_id uuid NOT NULL, name text NOT NULL CHECK(length(name) BETWEEN 1 AND 120),
 escrow_public text NOT NULL, escrow_threshold smallint NOT NULL, escrow_shares smallint NOT NULL,
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(instance_id,org_id), UNIQUE(instance_id,name),
 CHECK(escrow_threshold>=2 AND escrow_shares BETWEEN escrow_threshold AND 16)
);
CREATE TABLE vault_personal.principals (
 instance_id text NOT NULL, org_id uuid NOT NULL, principal_id uuid NOT NULL,
 display_name text NOT NULL CHECK(length(display_name) BETWEEN 1 AND 120),
 email text NOT NULL DEFAULT '' CHECK(length(email)<=254),
 status text NOT NULL DEFAULT 'active' CHECK(status IN ('active','suspended','closed')),
 hold_reason text NOT NULL DEFAULT '', created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 suspended_at timestamptz, closed_at timestamptz,
 vault_id uuid NOT NULL, bundle jsonb, bundle_version integer NOT NULL DEFAULT 0,
 key_record jsonb, key_generation integer NOT NULL DEFAULT 0,
 seq bigint NOT NULL DEFAULT 0, collected_seq bigint NOT NULL DEFAULT 0,
 rekey_wanted boolean NOT NULL DEFAULT false,
 PRIMARY KEY(instance_id,org_id,principal_id), UNIQUE(instance_id,principal_id), UNIQUE(instance_id,vault_id),
 FOREIGN KEY(instance_id,org_id) REFERENCES vault_personal.orgs,
 CHECK((bundle IS NULL)=(bundle_version=0) AND (key_record IS NULL)=(key_generation=0))
);
CREATE TABLE vault_personal.devices (
 instance_id text NOT NULL, device_id uuid NOT NULL, principal_id uuid NOT NULL,
 token_hash text NOT NULL CHECK(token_hash ~ '^[0-9a-f]{64}$'),
 name text NOT NULL CHECK(length(name) BETWEEN 1 AND 80), platform text NOT NULL,
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(), last_seen_at timestamptz, revoked_at timestamptz,
 PRIMARY KEY(instance_id,device_id), UNIQUE(instance_id,token_hash),
 FOREIGN KEY(instance_id,principal_id) REFERENCES vault_personal.principals(instance_id,principal_id)
);
CREATE INDEX devices_principal ON vault_personal.devices(instance_id,principal_id);
CREATE TABLE vault_personal.invitations (
 instance_id text NOT NULL, invitation_id uuid NOT NULL, code_hash text NOT NULL CHECK(code_hash ~ '^[0-9a-f]{64}$'),
 principal_id uuid NOT NULL, created_by text NOT NULL,
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(), expires_at timestamptz NOT NULL,
 device_id uuid, revoked_at timestamptz,
 PRIMARY KEY(instance_id,invitation_id), UNIQUE(instance_id,code_hash),
 FOREIGN KEY(instance_id,principal_id) REFERENCES vault_personal.principals(instance_id,principal_id)
);
CREATE INDEX invitations_principal ON vault_personal.invitations(instance_id,principal_id);
-- `versions` porte la version courante d'une fiche ET ses branches : même contenu, même forme.
CREATE TABLE vault_personal.items (
 instance_id text NOT NULL, vault_id uuid NOT NULL, item_id uuid NOT NULL,
 epoch uuid NOT NULL, revision bigint NOT NULL, change_seq bigint NOT NULL,
 state text NOT NULL CHECK(state IN ('live','trash','purged')), trashed_at timestamptz, purged_at timestamptz,
 current_version uuid,
 PRIMARY KEY(instance_id,vault_id,item_id), UNIQUE(instance_id,vault_id,change_seq),
 FOREIGN KEY(instance_id,vault_id) REFERENCES vault_personal.principals(instance_id,vault_id),
 CHECK((state='purged')=(current_version IS NULL) AND (state='purged')=(purged_at IS NOT NULL)),
 CHECK((state='trash')<=(trashed_at IS NOT NULL))
);
CREATE INDEX items_trash ON vault_personal.items(instance_id,trashed_at) WHERE state='trash';
CREATE TABLE vault_personal.versions (
 instance_id text NOT NULL, vault_id uuid NOT NULL, item_id uuid NOT NULL, mutation_id uuid NOT NULL,
 parent_epoch uuid, parent_revision bigint, state text NOT NULL CHECK(state IN ('live','trash')),
 generation integer NOT NULL, wrapped_key text NOT NULL, content text NOT NULL,
 device_id uuid NOT NULL, created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(instance_id,vault_id,mutation_id),
 FOREIGN KEY(instance_id,vault_id,item_id) REFERENCES vault_personal.items DEFERRABLE INITIALLY DEFERRED,
 CHECK((parent_epoch IS NULL)=(parent_revision IS NULL))
);
CREATE INDEX versions_item ON vault_personal.versions(instance_id,vault_id,item_id);
CREATE TABLE vault_personal.mutations (
 instance_id text NOT NULL, vault_id uuid NOT NULL, mutation_id uuid NOT NULL,
 digest text NOT NULL, result jsonb NOT NULL, created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY(instance_id,vault_id,mutation_id)
);
CREATE INDEX mutations_age ON vault_personal.mutations(instance_id,created_at);
CREATE TABLE vault_personal.recoveries (
 instance_id text NOT NULL, recovery_id uuid NOT NULL, org_id uuid NOT NULL, principal_id uuid NOT NULL,
 reason text NOT NULL CHECK(length(reason) BETWEEN 10 AND 500),
 requested_by text NOT NULL, requested_name text NOT NULL, created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 approvals jsonb NOT NULL DEFAULT '[]', approved_at timestamptz, downloaded_at timestamptz, cancelled_at timestamptz,
 PRIMARY KEY(instance_id,recovery_id),
 FOREIGN KEY(instance_id,org_id,principal_id) REFERENCES vault_personal.principals
);
CREATE INDEX recoveries_principal ON vault_personal.recoveries(instance_id,principal_id);
-- Retraits à ne jamais oublier après une restauration ; copiés dans OpenBao (journal.py).
CREATE TABLE vault_personal.withdrawals (
 instance_id text NOT NULL, n bigint NOT NULL CHECK(n>0), event jsonb NOT NULL,
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(), journaled_at timestamptz,
 PRIMARY KEY(instance_id,n)
);
CREATE INDEX withdrawals_pending ON vault_personal.withdrawals(instance_id,n) WHERE journaled_at IS NULL;
CREATE TABLE vault_personal.events (
 seq bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY, instance_id text NOT NULL,
 org_id uuid, principal_id uuid, kind text NOT NULL, actor text NOT NULL, detail jsonb NOT NULL DEFAULT '{}',
 created_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE INDEX events_principal ON vault_personal.events(instance_id,principal_id,seq);
