--liquibase formatted sql

--changeset sekanko:016-announcement
--comment: Service messages sent by an administrator to every account with a confirmed e-mail address (notice of the end of the Service, information about a personal data breach). The row is the record of the notice: who, when, what, to how many accounts and with what result.

CREATE TABLE announcement (
    id              uuid         NOT NULL,
    subject         varchar(200) NOT NULL,
    body            text         NOT NULL,
    sent_by         varchar(100) NOT NULL,
    created_at      timestamptz  NOT NULL,
    recipient_count int          NOT NULL,
    sent_count      int          NOT NULL DEFAULT 0,
    failed_count    int          NOT NULL DEFAULT 0,
    finished_at     timestamptz,
    CONSTRAINT pk_announcement PRIMARY KEY (id)
);

CREATE INDEX ix_announcement_created ON announcement (created_at);

--rollback DROP TABLE announcement;
