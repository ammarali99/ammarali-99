-- The public key that a signed version belongs to. A phone that has cards signed with the spare key takes no others any more.
ALTER TABLE releases ADD COLUMN IF NOT EXISTS signed_by text;
