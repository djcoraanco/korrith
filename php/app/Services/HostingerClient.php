<?php

namespace App\Services;

use GuzzleHttp\Client;
use Illuminate\Support\Facades\Cache;

class HostingerClient
{
    protected $client;

    public function __construct()
    {
        $this->client = new Client(['base_uri' => 'https://api.hostinger.com']);
    }

    public function getMonarxRaw($vmId)
    {
        $cacheKey = "hostinger:monarx:$vmId";
        if (Cache::has($cacheKey)) return Cache::get($cacheKey);

        // Placeholder: actual API call and error handling
        try {
            $res = $this->client->get('/monarx/' . $vmId, [ 'headers'=>['Authorization'=>'Bearer '.env('HOSTINGER_API_TOKEN')] ]);
            $data = json_decode($res->getBody()->getContents(), true);
            Cache::put($cacheKey, $data, now()->addMinutes(30));
            return $data;
        } catch (\Exception $e) {
            return null;
        }
    }
}
