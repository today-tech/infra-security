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

package infra.security.config.annotation.method.configuration;

import infra.beans.factory.annotation.Autowired;
import infra.beans.factory.config.BeanDefinition;
import infra.context.annotation.Bean;
import infra.context.annotation.Configuration;
import infra.context.annotation.Fallback;
import infra.context.annotation.ImportAware;
import infra.context.annotation.Role;
import infra.core.type.AnnotationMetadata;
import infra.security.access.expression.method.DefaultMethodSecurityExpressionHandler;
import infra.security.config.core.GrantedAuthorityDefaults;

/**
 * @author Rob Winch
 * @author Tadaya Tsuyukubo
 */
@Configuration(proxyBeanMethods = false)
@Role(BeanDefinition.ROLE_INFRASTRUCTURE)
class ReactiveMethodSecurityConfiguration implements ImportAware {

  private int advisorOrder;

  private GrantedAuthorityDefaults grantedAuthorityDefaults;

  @Bean
  @Role(BeanDefinition.ROLE_INFRASTRUCTURE)
  @Fallback
  static DefaultMethodSecurityExpressionHandler methodSecurityExpressionHandler(
          ReactiveMethodSecurityConfiguration configuration) {
    DefaultMethodSecurityExpressionHandler handler = new DefaultMethodSecurityExpressionHandler();
    if (configuration.grantedAuthorityDefaults != null) {
      handler.setDefaultRolePrefix(configuration.grantedAuthorityDefaults.getRolePrefix());
    }
    return handler;
  }

  @Override
  public void setImportMetadata(AnnotationMetadata importMetadata) {
    this.advisorOrder = (int) importMetadata.getAnnotationAttributes(EnableReactiveMethodSecurity.class.getName())
            .get("order");
  }

  @Autowired(required = false)
  void setGrantedAuthorityDefaults(GrantedAuthorityDefaults grantedAuthorityDefaults) {
    this.grantedAuthorityDefaults = grantedAuthorityDefaults;
  }

}
