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

package infra.security.config.annotation.web.configuration;

import infra.beans.factory.ObjectProvider;
import infra.beans.factory.config.BeanDefinition;
import infra.context.annotation.Bean;
import infra.context.annotation.Configuration;
import infra.context.annotation.Role;

import infra.security.authentication.AuthenticationManager;
import infra.security.authentication.ObservationAuthenticationManager;
import infra.security.authorization.AuthorizationManager;
import infra.security.authorization.ObservationAuthorizationManager;
import infra.security.config.ObjectPostProcessor;
import infra.security.config.observation.SecurityObservationSettings;
import infra.security.web.FilterChainProxy.FilterChainDecorator;
import infra.security.web.ObservationFilterChainDecorator;
import io.micrometer.observation.ObservationRegistry;
import infra.web.ServerHttpExchange;

@Configuration(proxyBeanMethods = false)
@Role(BeanDefinition.ROLE_INFRASTRUCTURE)
class ObservationConfiguration {

  private static final SecurityObservationSettings all = SecurityObservationSettings.withDefaults()
          .shouldObserveRequests(true)
          .shouldObserveAuthentications(true)
          .shouldObserveAuthorizations(true)
          .build();

  @Bean
  @Role(BeanDefinition.ROLE_INFRASTRUCTURE)
  static ObjectPostProcessor<AuthorizationManager<ServerHttpExchange>> webAuthorizationManagerPostProcessor(
          ObjectProvider<ObservationRegistry> registry, ObjectProvider<SecurityObservationSettings> predicate) {
    return new ObjectPostProcessor<>() {
      @Override
      public AuthorizationManager postProcess(AuthorizationManager object) {
        ObservationRegistry r = registry.getIfUnique(() -> ObservationRegistry.NOOP);
        boolean active = !r.isNoop() && predicate.getIfUnique(() -> all).shouldObserveAuthorizations();
        return active ? new ObservationAuthorizationManager<>(r, object) : object;
      }
    };
  }

  @Bean
  @Role(BeanDefinition.ROLE_INFRASTRUCTURE)
  static ObjectPostProcessor<AuthenticationManager> authenticationManagerPostProcessor(
          ObjectProvider<ObservationRegistry> registry, ObjectProvider<SecurityObservationSettings> predicate) {
    return new ObjectPostProcessor<>() {
      @Override
      public AuthenticationManager postProcess(AuthenticationManager object) {
        ObservationRegistry r = registry.getIfUnique(() -> ObservationRegistry.NOOP);
        boolean active = !r.isNoop() && predicate.getIfUnique(() -> all).shouldObserveAuthentications();
        return active ? new ObservationAuthenticationManager(r, object) : object;
      }
    };
  }

  @Bean
  @Role(BeanDefinition.ROLE_INFRASTRUCTURE)
  static ObjectPostProcessor<FilterChainDecorator> filterChainDecoratorPostProcessor(
          ObjectProvider<ObservationRegistry> registry, ObjectProvider<SecurityObservationSettings> predicate) {
    return new ObjectPostProcessor<>() {
      @Override
      public FilterChainDecorator postProcess(FilterChainDecorator object) {
        ObservationRegistry r = registry.getIfUnique(() -> ObservationRegistry.NOOP);
        boolean active = !r.isNoop() && predicate.getIfUnique(() -> all).shouldObserveRequests();
        return active ? new ObservationFilterChainDecorator(r) : object;
      }
    };
  }

}
