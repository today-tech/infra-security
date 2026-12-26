/*
 * Copyright 2004-present the original author or authors.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      https://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package infra.security.messaging.web.socket.server;

import org.jspecify.annotations.Nullable;

import java.util.Map;

import infra.security.web.csrf.CsrfToken;
import infra.security.web.csrf.DefaultCsrfToken;
import infra.security.web.csrf.DeferredCsrfToken;
import infra.web.ServerHttpExchange;
import infra.web.socket.WebSocketHandler;
import infra.web.socket.server.HandshakeInterceptor;

/**
 * Loads a CsrfToken from the ServerHttpExchange to populate the
 * WebSocket attributes. This is used as the expected CsrfToken when validating connection
 * requests to ensure only the same origin connects.
 *
 * @author Rob Winch
 * @author Steve Riesenberg
 */
public final class CsrfTokenHandshakeInterceptor implements HandshakeInterceptor {

  @Override
  public boolean beforeHandshake(ServerHttpExchange request, WebSocketHandler wsHandler, Map<String, Object> attributes) throws Exception {
    DeferredCsrfToken deferredCsrfToken = (DeferredCsrfToken) request.getAttribute(DeferredCsrfToken.class.getName());
    if (deferredCsrfToken == null) {
      return true;
    }
    CsrfToken csrfToken = deferredCsrfToken.get();
    // Ensure the values of the CsrfToken are copied into a new token so the old token
    // is available for garbage collection.
    // This is required because the original token could hold a reference to the
    // ServerHttpExchange/Response of the handshake request.
    CsrfToken resolvedCsrfToken = new DefaultCsrfToken(csrfToken.getHeaderName(), csrfToken.getParameterName(),
            csrfToken.getToken());
    attributes.put(CsrfToken.class.getName(), resolvedCsrfToken);
    return true;
  }

  @Override
  public void afterHandshake(ServerHttpExchange request, WebSocketHandler wsHandler, @Nullable Throwable exception) {
  }
}
