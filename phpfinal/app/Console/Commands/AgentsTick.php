<?php

namespace App\Console\Commands;

use Illuminate\Console\Command;

class AgentsTick extends Command
{
    protected $signature = 'agents:tick';
    protected $description = 'Run agents tick (stub)';

    public function handle()
    {
        $this->info('agents:tick stub executed');
        return 0;
    }
}
