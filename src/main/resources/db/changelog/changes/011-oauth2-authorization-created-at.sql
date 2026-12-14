--liquibase formatted sql

--changeset sekanko:011-oauth2-authorization-created-at
--comment: Creation time of an authorization, filled by the database (Spring lists the columns in its INSERT). Lets the cleanup job remove authorizations without any token - e.g. a consent page that was closed - which have no expiry date to judge them by. Existing rows get the migration time.

ALTER TABLE oauth2_authorization
    ADD COLUMN created_at timestamptz NOT NULL DEFAULT now();

--rollback ALTER TABLE oauth2_authorization DROP COLUMN created_at;
