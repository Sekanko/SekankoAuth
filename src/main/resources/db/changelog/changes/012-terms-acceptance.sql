--liquibase formatted sql

--changeset sekanko:012-terms-acceptance
--comment: When and which version of the terms the user accepted (at registration, local or by a Discord login). Empty for accounts created before.

ALTER TABLE sekanko_users
    ADD COLUMN terms_accepted_at timestamptz;

ALTER TABLE sekanko_users
    ADD COLUMN terms_version varchar(50);

--rollback ALTER TABLE sekanko_users DROP COLUMN terms_version;
--rollback ALTER TABLE sekanko_users DROP COLUMN terms_accepted_at;
