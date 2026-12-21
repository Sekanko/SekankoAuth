--liquibase formatted sql

--changeset sekanko:006-user-created-at-and-pending-email
--comment: Registration date (start of the e-mail verification grace period) and the new address waiting for confirmation after an e-mail change. Existing accounts get the migration date.

ALTER TABLE sekanko_users
    ADD COLUMN created_at timestamptz NOT NULL DEFAULT now();

ALTER TABLE sekanko_users
    ADD COLUMN pending_email varchar(255);

ALTER TABLE sekanko_users
    ADD CONSTRAINT ck_sekanko_users_pending_email_lowercase
        CHECK (pending_email = lower(btrim(pending_email)));

--rollback ALTER TABLE sekanko_users DROP CONSTRAINT ck_sekanko_users_pending_email_lowercase;
--rollback ALTER TABLE sekanko_users DROP COLUMN pending_email;
--rollback ALTER TABLE sekanko_users DROP COLUMN created_at;
