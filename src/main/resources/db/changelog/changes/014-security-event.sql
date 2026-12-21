--liquibase formatted sql

--changeset sekanko:014-security-event
--comment: Security event log (logins, password and e-mail changes, blocking...). user_id is cleared when the account is deleted; the login stays until the retention period (sekanko.audit.retention) passes.

CREATE TABLE security_event (
    id         uuid         NOT NULL,
    user_id    uuid,
    login      varchar(255),
    type       varchar(50)  NOT NULL,
    ip         varchar(45),
    user_agent varchar(255),
    details    varchar(500),
    created_at timestamptz  NOT NULL,
    CONSTRAINT pk_security_event PRIMARY KEY (id),
    CONSTRAINT fk_security_event_user FOREIGN KEY (user_id) REFERENCES sekanko_users (id) ON DELETE SET NULL
);

CREATE INDEX ix_security_event_user_created ON security_event (user_id, created_at);
CREATE INDEX ix_security_event_created ON security_event (created_at);

--rollback DROP TABLE security_event;
