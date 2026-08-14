-- Harvest-now-decrypt-later (HNDL) forward dating: the operator-stated data-sensitivity LIFETIME in
-- years for a crown-jewel site (how long the data behind it stays sensitive). The HNDL assessment uses
-- it to forward-date when harvested-now traffic on a quantum-vulnerable channel becomes exposed (the
-- data is still sensitive when the channel's classical crypto can be broken). Null = lifetime not
-- stated, so HNDL reads honest-unavailable for that flow (never a fabricated date). It moves no score.
ALTER TABLE "Site" ADD COLUMN "dataSensitivityYears" INTEGER;
