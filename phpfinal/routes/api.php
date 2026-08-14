<?php

use Illuminate\Http\Request;
use Illuminate\Support\Facades\Route;
use App\Services\ArgusService;

Route::post('/argus/run', function (Request $request) {
    $service = new ArgusService();
    return response()->json($service->runArgusInsights($request->input('orgId'), $request->input('trigger')));
});
