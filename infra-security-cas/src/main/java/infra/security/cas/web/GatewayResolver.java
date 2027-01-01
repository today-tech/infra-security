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

/**
 * @author <a href="https://github.com/TAKETODAY">海子 Yang</a>
 * @since 1.0 2026/6/9 21:16
 */
public interface GatewayResolver {

  /**
   * Determines if the request has  been gatewayed already.  Should also do gateway clean up.
   *
   * @param request the current exchange
   * @param serviceUrl the service url
   * @return true if yes, false otherwise.
   */
  boolean hasGatewayedAlready(ServerHttpExchange request, String serviceUrl);

  /**
   * Storage the request for gatewaying and return the service url, which can be modified.
   *
   * @param request the current exchange
   * @param serviceUrl the service url
   * @return the potentially modified service url to redirect to
   */
  String storeGatewayInformation(ServerHttpExchange request, String serviceUrl);

}
