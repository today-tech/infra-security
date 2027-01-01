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

import org.aopalliance.intercept.MethodInvocation;

import infra.beans.factory.ObjectProvider;
import infra.beans.factory.config.BeanDefinition;
import infra.context.annotation.Bean;
import infra.context.annotation.Configuration;
import infra.context.annotation.Role;
import infra.security.authorization.ObservationReactiveAuthorizationManager;
import infra.security.authorization.ReactiveAuthorizationManager;
import infra.security.authorization.method.MethodInvocationResult;
import infra.security.config.ObjectPostProcessor;
import infra.security.config.observation.SecurityObservationSettings;
import io.micrometer.observation.ObservationRegistry;

@Configuration(proxyBeanMethods = false)
@Role(BeanDefinition.ROLE_INFRASTRUCTURE)
class ReactiveMethodObservationConfiguration {

  private static final SecurityObservationSettings all = SecurityObservationSettings.withDefaults()
          .shouldObserveRequests(true)
          .shouldObserveAuthentications(true)
          .shouldObserveAuthorizations(true)
          .build();

  @Bean
  @Role(BeanDefinition.ROLE_INFRASTRUCTURE)
  static ObjectPostProcessor<ReactiveAuthorizationManager<MethodInvocation>> methodAuthorizationManagerPostProcessor(
          ObjectProvider<ObservationRegistry> registry, ObjectProvider<SecurityObservationSettings> predicate) {
    return new ObjectPostProcessor<>() {
      @Override
      public ReactiveAuthorizationManager postProcess(ReactiveAuthorizationManager object) {
        ObservationRegistry r = registry.getIfUnique(() -> ObservationRegistry.NOOP);
        boolean active = !r.isNoop() && predicate.getIfUnique(() -> all).shouldObserveAuthorizations();
        return active ? new ObservationReactiveAuthorizationManager<>(r, object) : object;
      }
    };
  }

  @Bean
  @Role(BeanDefinition.ROLE_INFRASTRUCTURE)
  static ObjectPostProcessor<ReactiveAuthorizationManager<MethodInvocationResult>> methodResultAuthorizationManagerPostProcessor(
          ObjectProvider<ObservationRegistry> registry, ObjectProvider<SecurityObservationSettings> predicate) {
    return new ObjectPostProcessor<>() {
      @Override
      public ReactiveAuthorizationManager postProcess(ReactiveAuthorizationManager object) {
        ObservationRegistry r = registry.getIfUnique(() -> ObservationRegistry.NOOP);
        boolean active = !r.isNoop() && predicate.getIfUnique(() -> all).shouldObserveAuthorizations();
        return active ? new ObservationReactiveAuthorizationManager<>(r, object) : object;
      }
    };
  }

}
