<?php

namespace App\Services;

class ArgusService {
    public function runArgusInsights($orgId, $trigger) {
        return ['status' => 'stub', 'org' => $orgId, 'trigger' => $trigger];
    }

    public function callModel(string $prompt) {
        return ['model' => 'stub', 'response' => 'stubbed'];
    }
}
