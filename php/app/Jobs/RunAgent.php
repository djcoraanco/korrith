<?php

namespace App\Jobs;

use Illuminate\Bus\Queueable;
use Illuminate\Contracts\Queue\ShouldQueue;
use Illuminate\Queue\InteractsWithQueue;
use Illuminate\Queue\SerializesModels;

class RunAgent implements ShouldQueue
{
    use InteractsWithQueue, Queueable, SerializesModels;

    public $orgId;
    public $agentId;

    public function __construct($orgId, $agentId)
    {
        $this->orgId = $orgId;
        $this->agentId = $agentId;
    }

    public function handle()
    {
        // TODO: call ArgusService or specific agent logic
        $service = new \App\Services\ArgusService();
        $service->runArgusInsights($this->orgId, ['agentId'=>$this->agentId]);
    }
}
