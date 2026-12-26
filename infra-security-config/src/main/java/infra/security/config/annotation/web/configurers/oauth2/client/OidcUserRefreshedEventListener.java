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

package infra.security.config.annotation.web.configurers.oauth2.client;

import infra.context.ApplicationListener;
import infra.security.core.context.SecurityContext;
import infra.security.core.context.SecurityContextHolder;
import infra.security.core.context.SecurityContextHolderStrategy;
import infra.security.oauth2.client.oidc.authentication.event.OidcUserRefreshedEvent;
import infra.security.web.context.HttpSessionSecurityContextRepository;
import infra.security.web.context.SecurityContextRepository;
import infra.util.Assert;
import infra.web.HttpExchangeHolder;

/**
 * An {@link ApplicationListener} that listens for events of type
 * {@link OidcUserRefreshedEvent} and refreshes the {@link SecurityContext}.
 *
 * @author Steve Riesenberg
 * @see infra.security.oauth2.client.oidc.authentication.OidcAuthorizedClientRefreshedEventListener
 */
final class OidcUserRefreshedEventListener implements ApplicationListener<OidcUserRefreshedEvent> {

  private SecurityContextHolderStrategy securityContextHolderStrategy = SecurityContextHolder
          .getContextHolderStrategy();

  private SecurityContextRepository securityContextRepository = new HttpSessionSecurityContextRepository();

  @Override
  public void onApplicationEvent(OidcUserRefreshedEvent event) {
    SecurityContext securityContext = this.securityContextHolderStrategy.createEmptyContext();
    securityContext.setAuthentication(event.getAuthentication());
    this.securityContextHolderStrategy.setContext(securityContext);

    var current = HttpExchangeHolder.current();
    if (current == null) {
      return;
    }

    this.securityContextRepository.saveContext(securityContext, current);
  }

  /**
   * Sets the {@link SecurityContextHolderStrategy} to use. The default action is to use
   * the {@link SecurityContextHolderStrategy} stored in {@link SecurityContextHolder}.
   *
   * @param securityContextHolderStrategy the {@link SecurityContextHolderStrategy} to
   * use
   */
  void setSecurityContextHolderStrategy(SecurityContextHolderStrategy securityContextHolderStrategy) {
    Assert.notNull(securityContextHolderStrategy, "securityContextHolderStrategy is required");
    this.securityContextHolderStrategy = securityContextHolderStrategy;
  }

  /**
   * Sets the {@link SecurityContextRepository} to save the {@link SecurityContext} upon
   * receiving an {@link OidcUserRefreshedEvent}.
   *
   * @param securityContextRepository the {@link SecurityContextRepository} to use
   */
  void setSecurityContextRepository(SecurityContextRepository securityContextRepository) {
    Assert.notNull(securityContextRepository, "securityContextRepository is required");
    this.securityContextRepository = securityContextRepository;
  }

}
