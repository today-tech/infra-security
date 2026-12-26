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

package infra.security.ldap;

import infra.beans.factory.DisposableBean;
import infra.context.annotation.Bean;
import infra.context.annotation.Configuration;
import infra.ldap.core.ContextSource;

import infra.security.ldap.server.UnboundIdContainer;

/**
 * @author Eddú Meléndez
 */
@Configuration
public class UnboundIdContainerConfig implements DisposableBean {

  private UnboundIdContainer container;

  @Bean
  UnboundIdContainer ldapContainer() {
    this.container = new UnboundIdContainer("dc=springframework,dc=org", "classpath:test-server.ldif");
    this.container.setPort(0);
    return this.container;
  }

  @Bean
  ContextSource contextSource(UnboundIdContainer ldapContainer) {
    return new DefaultInfraSecurityContextSource(
            "ldap://127.0.0.1:" + ldapContainer.getPort() + "/dc=springframework,dc=org");
  }

  @Override
  public void destroy() {
    this.container.stop();
  }

}
