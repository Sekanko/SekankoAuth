--liquibase formatted sql

--changeset sekanko:013-user-block-reason
--comment: Why and when an administrator blocked the account; shown to the user and in the admin panel. Empty for active accounts.

ALTER TABLE sekanko_users
    ADD COLUMN blocked_reason varchar(500);

ALTER TABLE sekanko_users
    ADD COLUMN blocked_at timestamptz;

--rollback ALTER TABLE sekanko_users DROP COLUMN blocked_at;
--rollback ALTER TABLE sekanko_users DROP COLUMN blocked_reason;
