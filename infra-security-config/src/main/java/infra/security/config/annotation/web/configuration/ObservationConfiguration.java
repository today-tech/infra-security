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

// Modifications Copyright 2026 - 2027 the TODAY authors.

package infra.security.config.annotation.web.configuration;

import infra.beans.factory.ObjectProvider;
import infra.beans.factory.config.BeanDefinition;
import infra.context.annotation.Bean;
import infra.context.annotation.Configuration;
import infra.context.annotation.Role;
import infra.security.authentication.AuthenticationManager;
import infra.security.authorization.AuthorizationManager;
import infra.security.config.ObjectPostProcessor;
import infra.security.config.observation.ObservationObjectPostProcessor;
import infra.security.config.observation.SecurityObservationSettings;
import infra.security.web.FilterChainProxy.FilterChainDecorator;
import infra.security.web.ObservationFilterChainDecorator;
import infra.web.ServerHttpExchange;
import io.micrometer.observation.ObservationRegistry;

@Configuration(proxyBeanMethods = false)
@Role(BeanDefinition.ROLE_INFRASTRUCTURE)
class ObservationConfiguration {

  @Bean
  @Role(BeanDefinition.ROLE_INFRASTRUCTURE)
  static ObjectPostProcessor<AuthorizationManager<ServerHttpExchange>> webAuthorizationManagerPostProcessor(
          ObjectProvider<ObservationRegistry> registry, ObjectProvider<SecurityObservationSettings> settings) {
    return ObservationObjectPostProcessor.authorization(registry, settings);
  }

  @Bean
  @Role(BeanDefinition.ROLE_INFRASTRUCTURE)
  static ObjectPostProcessor<AuthenticationManager> authenticationManagerPostProcessor(
          ObjectProvider<ObservationRegistry> registry, ObjectProvider<SecurityObservationSettings> settings) {
    return ObservationObjectPostProcessor.authentication(registry, settings);
  }

  @Bean
  @Role(BeanDefinition.ROLE_INFRASTRUCTURE)
  static ObjectPostProcessor<FilterChainDecorator> filterChainDecoratorPostProcessor(
          ObjectProvider<ObservationRegistry> registry, ObjectProvider<SecurityObservationSettings> settings) {
    return ObservationObjectPostProcessor.requests(registry, settings, ObservationFilterChainDecorator::new);
  }

}
