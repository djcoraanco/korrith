<?php

namespace App\Console\Commands;

use Illuminate\Console\Command;

class AgentsTickCommand extends Command
{
    protected $signature = 'agents:tick';
    protected $description = 'Run scheduled agents tick (fallback without Redis)';

    public function handle()
    {
        // TODO: implement scheduling logic to enqueue Jobs or run short agents inline
        $this->info('Agents tick executed (placeholder)');
        return 0;
    }
}
