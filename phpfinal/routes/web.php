<?php

use Illuminate\Support\Facades\Route;

Route::get('/', function () {
    return response('OK');
});

use Illuminate\Http\Request;
use App\Services\ArgusService;

Route::post('/api/argus/run', function (Request $request) {
    $service = new ArgusService();
    return response()->json($service->runArgusInsights($request->input('orgId'), $request->input('trigger')));
});
