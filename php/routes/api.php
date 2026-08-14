<?php

use Illuminate\Support\Facades\Route;

// API routes placeholder

Route::post('/argus/run', [\App\Http\Controllers\ArgusController::class, 'run']);
Route::post('/agents/run', [\App\Http\Controllers\AgentController::class, 'run']);
Route::get('/health', function(){ return response()->json(['ok'=>true]); });
