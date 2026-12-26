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

package infra.security.cas.web;

import infra.util.Assert;
import infra.security.cas.ServiceProperties;
import infra.security.web.util.matcher.RequestMatcher;
import infra.web.ServerHttpExchange;

/**
 * A {@link RequestMatcher} implementation that delegates the check to an instance of
 * {@link GatewayResolver}. The request is marked as "gatewayed" using the configured
 * {@link GatewayResolver} to avoid infinite loop.
 *
 * @author Michael Remond
 * @author Marcus da Coregio
 */
public final class CasGatewayResolverRequestMatcher implements RequestMatcher {

  private final ServiceProperties serviceProperties;

  private GatewayResolver gatewayStorage = new DefaultGatewayResolverImpl();

  public CasGatewayResolverRequestMatcher(ServiceProperties serviceProperties) {
    Assert.notNull(serviceProperties, "serviceProperties is required");
    this.serviceProperties = serviceProperties;
  }

  @Override
  public boolean matches(ServerHttpExchange request) {
    boolean wasGatewayed = this.gatewayStorage.hasGatewayedAlready(request, this.serviceProperties.getService());
    if (!wasGatewayed) {
      this.gatewayStorage.storeGatewayInformation(request, this.serviceProperties.getService());
      return true;
    }
    return false;
  }

  /**
   * Sets the {@link GatewayResolver} to check if the request was already gatewayed.
   * Defaults to {@link DefaultGatewayResolverImpl}
   *
   * @param gatewayStorage the {@link GatewayResolver} to use. Cannot be null.
   */
  public void setGatewayStorage(GatewayResolver gatewayStorage) {
    Assert.notNull(gatewayStorage, "gatewayStorage is required");
    this.gatewayStorage = gatewayStorage;
  }

}
