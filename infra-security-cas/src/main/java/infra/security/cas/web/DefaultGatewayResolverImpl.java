/*
 * Copyright 2026 - 2027 the TODAY authors.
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

package infra.security.cas.web;

import infra.web.ServerHttpExchange;

public final class DefaultGatewayResolverImpl implements GatewayResolver {

  public static final String CONST_CAS_GATEWAY = "_const_cas_gateway_";

  @Override
  public boolean hasGatewayedAlready(final ServerHttpExchange request, final String serviceUrl) {
    final var session = request.getSession(false);

    if (session == null) {
      return false;
    }

    return session.getAttribute(CONST_CAS_GATEWAY) != null;
  }

  @Override
  public String storeGatewayInformation(final ServerHttpExchange request, final String serviceUrl) {
    request.getSession().setAttribute(CONST_CAS_GATEWAY, "yes");
    return serviceUrl;
  }
}
