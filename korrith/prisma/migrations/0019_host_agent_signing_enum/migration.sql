-- Two-party scope-authorization signing: new workflow states on the authorization status enum.
-- Added in their own migration so the values are committed before the table below uses them
-- (PostgreSQL refuses to use a newly added enum value in the same transaction).
ALTER TYPE "HostAgentAuthorizationStatus" ADD VALUE 'draft';
ALTER TYPE "HostAgentAuthorizationStatus" ADD VALUE 'client_signed';
ALTER TYPE "HostAgentAuthorizationStatus" ADD VALUE 'rejected';
