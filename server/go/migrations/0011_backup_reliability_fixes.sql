-- Phase 7 fixes.
-- verify_operation_id links an on-demand integrity check ("Verify") to the
-- recovery point it checks, so the engine can record the outcome.
-- prune_claimed_at records when retention claimed a point for deletion, so a
-- claim whose forget operation was never queued can be released.
ALTER TABLE backup_recovery_points ADD COLUMN IF NOT EXISTS verify_operation_id UUID;
ALTER TABLE backup_recovery_points ADD COLUMN IF NOT EXISTS prune_claimed_at TIMESTAMPTZ;
CREATE INDEX IF NOT EXISTS backup_rp_verify_op_idx ON backup_recovery_points(verify_operation_id) WHERE verify_operation_id IS NOT NULL;
