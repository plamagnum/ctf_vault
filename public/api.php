<?php

declare(strict_types=1);

/**
 * Single REST API entry point. nginx routes every /api/* request here.
 */

use App\Controllers\ExportController;
use App\Controllers\ImportController;
use App\Controllers\ItemController;
use App\Controllers\SearchController;
use App\Controllers\TargetController;
use App\Database;
use App\HttpException;
use App\Request;
use App\Response;
use App\Router;

require dirname(__DIR__) . '/src/autoload.php';

$debug = getenv('APP_DEBUG') === '1';

try {
    $request = Request::fromGlobals();

    // --- DNS-rebinding protection: only accept configured Host headers. -----
    $allowedHosts = array_filter(array_map('trim', explode(',', getenv('ALLOWED_HOSTS') ?: 'localhost,127.0.0.1')));
    $host = strtolower((string) ($request->header('host') ?? ''));
    $host = preg_replace('/:\d+$/', '', $host) ?? $host;      // strip port
    $host = trim($host, '[]');                                // IPv6 literal
    if (!in_array('*', $allowedHosts, true) && !in_array($host, array_map('strtolower', $allowedHosts), true)) {
        throw new HttpException(403, 'Host not allowed. Add it to ALLOWED_HOSTS.');
    }

    // --- CSRF protection: state-changing requests must carry a custom header,
    // which browsers only allow cross-origin after a CORS preflight we never approve.
    if (!in_array($request->method, ['GET', 'HEAD', 'OPTIONS'], true)
        && $request->header('x-requested-with') !== 'ctf-vault') {
        throw new HttpException(403, 'Missing X-Requested-With: ctf-vault header');
    }

    $router = new Router();

    $router->get('/api/health', static function (): array {
        Database::get()->query('SELECT 1');
        return ['status' => 'ok', 'time' => gmdate('c')];
    });

    // Targets
    $router->get('/api/targets', [TargetController::class, 'index']);
    $router->post('/api/targets', [TargetController::class, 'store']);
    $router->get('/api/targets/{id}', [TargetController::class, 'show']);
    $router->patch('/api/targets/{id}', [TargetController::class, 'update']);
    $router->delete('/api/targets/{id}', [TargetController::class, 'destroy']);

    // Target items
    foreach (['attacks', 'credentials', 'flags', 'links'] as $entity) {
        $router->post("/api/targets/{id}/{$entity}", static fn (Request $r, array $p) => (new ItemController())->store($entity, $r, $p));
        $router->patch("/api/{$entity}/{itemId}", static fn (Request $r, array $p) => (new ItemController())->update($entity, $r, $p));
        $router->delete("/api/{$entity}/{itemId}", static fn (Request $r, array $p) => (new ItemController())->destroy($entity, $r, $p));
    }
    $router->delete('/api/services/{itemId}', static fn (Request $r, array $p) => (new ItemController())->destroy('services', $r, $p));
    $router->delete('/api/web_paths/{itemId}', static fn (Request $r, array $p) => (new ItemController())->destroy('web_paths', $r, $p));

    // Global links / knowledge base
    $router->get('/api/links', [ItemController::class, 'listLinks']);
    $router->post('/api/links', [ItemController::class, 'storeGlobalLink']);

    // Import / search / export
    $router->post('/api/targets/{id}/import', [ImportController::class, 'import']);
    $router->get('/api/search', [SearchController::class, 'search']);
    $router->get('/api/targets/{id}/export', [ExportController::class, 'export']);

    $response = $router->dispatch($request);
} catch (HttpException $e) {
    $response = Response::error($e->status, $e->getMessage(), $e->details);
} catch (Throwable $e) {
    error_log(sprintf('[ctf-vault] %s: %s in %s:%d', $e::class, $e->getMessage(), $e->getFile(), $e->getLine()));
    $response = Response::error(500, 'Internal server error', $debug ? ['debug' => $e->getMessage()] : []);
}

$response->send();
