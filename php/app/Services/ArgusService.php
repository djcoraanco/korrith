<?php

namespace App\Services;

use Illuminate\Support\Facades\Cache;
use GuzzleHttp\Client;

class ArgusService
{
    public function runArgusInsights($orgId, $trigger = [])
    {
        // gather state, build prompt, use callModel when enabled
        $prompt = "[ARGUS PROMPT PLACEHOLDER] org:$orgId trigger:" . json_encode($trigger);
        $fingerprint = sha1($orgId . '|' . md5($prompt));
        $cacheKey = "argus:cache:$fingerprint";
        if (Cache::has($cacheKey)) return Cache::get($cacheKey);

        $result = $this->callModel($prompt);
        Cache::put($cacheKey, $result, now()->addHours(6));
        return $result;
    }

    public function callModel(string $prompt)
    {
        $apiKey = env('ANTHROPIC_API_KEY');
        if (empty($apiKey)) {
            // fallback deterministic logic
            return ['observations'=>[], 'summary'=>'deterministic fallback'];
        }

        $client = new Client(['base_uri'=>'https://api.anthropic.com']);
        $res = $client->post('/v1/complete', [
            'headers'=>['Authorization'=>'Bearer ' . $apiKey],
            'json'=>['model'=>env('ARGUS_MODEL','claude-v2'), 'prompt'=>$prompt]
        ]);
        return json_decode($res->getBody()->getContents(), true);
    }
}
