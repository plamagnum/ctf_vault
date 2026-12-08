<?php

declare(strict_types=1);

namespace App;

/**
 * Tiny REST router.
 *
 * Patterns use {name} placeholders that match one numeric path segment, e.g.
 *   $router->get('/api/targets/{id}', [TargetController::class, 'show']);
 * Handlers receive (Request $request, array $params) and return a Response
 * (or any JSON-serialisable value, which is wrapped into a 200 JSON response).
 */
final class Router
{
    /** @var array<int, array{method: string, regex: string, handler: callable|array{0: class-string, 1: string}}> */
    private array $routes = [];

    public function get(string $pattern, callable|array $handler): self
    {
        return $this->add('GET', $pattern, $handler);
    }

    public function post(string $pattern, callable|array $handler): self
    {
        return $this->add('POST', $pattern, $handler);
    }

    public function patch(string $pattern, callable|array $handler): self
    {
        return $this->add('PATCH', $pattern, $handler);
    }

    public function delete(string $pattern, callable|array $handler): self
    {
        return $this->add('DELETE', $pattern, $handler);
    }

    public function add(string $method, string $pattern, callable|array $handler): self
    {
        $regex = preg_replace('#\{([a-zA-Z_][a-zA-Z0-9_]*)\}#', '(?P<$1>[0-9]+)', rtrim($pattern, '/'));
        $this->routes[] = [
            'method'  => strtoupper($method),
            'regex'   => '#^' . $regex . '/?$#',
            'handler' => $handler,
        ];
        return $this;
    }

    public function dispatch(Request $request): Response
    {
        $allowed = [];
        foreach ($this->routes as $route) {
            if (!preg_match($route['regex'], $request->path, $m)) {
                continue;
            }
            if ($route['method'] !== $request->method) {
                $allowed[] = $route['method'];
                continue;
            }
            $params = [];
            foreach ($m as $k => $v) {
                if (is_string($k)) {
                    $params[$k] = (int) $v;
                }
            }
            $handler = $route['handler'];
            if (is_array($handler) && is_string($handler[0])) {
                $handler = [new $handler[0](), $handler[1]];
            }
            $result = $handler($request, $params);
            return $result instanceof Response ? $result : Response::json($result);
        }

        if ($allowed) {
            return new Response(
                405,
                (string) json_encode(['error' => 'Method not allowed']),
                ['Content-Type' => 'application/json; charset=utf-8', 'Allow' => implode(', ', array_unique($allowed))]
            );
        }
        throw HttpException::notFound('Endpoint not found: ' . $request->method . ' ' . $request->path);
    }
}
