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

package infra.security.config.observation;

import org.junit.jupiter.api.Test;

import infra.beans.factory.ObjectProvider;
import infra.beans.factory.support.StandardBeanFactory;
import infra.security.authentication.AuthenticationManager;
import infra.security.authentication.ObservationAuthenticationManager;
import infra.security.authentication.ReactiveAuthenticationManager;
import infra.security.config.ObjectPostProcessor;
import infra.security.web.FilterChainProxy.FilterChainDecorator;
import infra.security.web.ObservationFilterChainDecorator;
import io.micrometer.observation.ObservationRegistry;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verifyNoInteractions;

class ObservationObjectPostProcessorTests {

  private final StandardBeanFactory beans = new StandardBeanFactory();

  private final ObjectProvider<ObservationRegistry> registry = this.beans.getBeanProvider(ObservationRegistry.class);

  private final ObjectProvider<SecurityObservationSettings> settings = this.beans
          .getBeanProvider(SecurityObservationSettings.class);

  @Test
  void postProcessResolvesRegistryAndSettingsOnEachCall() {
    AuthenticationManager manager = authentication -> authentication;
    var processor = ObservationObjectPostProcessor.authentication(this.registry, this.settings);
    assertThat(processor.postProcess(manager)).isSameAs(manager);

    this.beans.registerSingleton("registry", mock(ObservationRegistry.class));
    assertThat(processor.postProcess(manager)).isInstanceOf(ObservationAuthenticationManager.class);

    this.beans.registerSingleton("settings", SecurityObservationSettings.noObservations());
    assertThat(processor.postProcess(manager)).isSameAs(manager);
  }

  @Test
  void postProcessWhenRegistryIsNoopThenSkipsSettings() {
    this.beans.registerSingleton("registry", ObservationRegistry.NOOP);
    ObjectProvider<SecurityObservationSettings> settings = mock();
    var processor = ObservationObjectPostProcessor.authentication(this.registry, settings);
    AuthenticationManager manager = authentication -> authentication;
    assertThat(processor.postProcess(manager)).isSameAs(manager);
    verifyNoInteractions(settings);
  }

  @Test
  void postProcessWhenRegistriesAreAmbiguousThenReturnsOriginalManager() {
    this.beans.registerSingleton("first", mock(ObservationRegistry.class));
    this.beans.registerSingleton("second", mock(ObservationRegistry.class));
    var processor = ObservationObjectPostProcessor.authentication(this.registry, this.settings);
    AuthenticationManager manager = authentication -> authentication;
    assertThat(processor.postProcess(manager)).isSameAs(manager);
  }

  @Test
  void requestsWhenSettingsAreMissingOrAmbiguousThenObservesRequests() {
    this.beans.registerSingleton("registry", mock(ObservationRegistry.class));
    ObjectPostProcessor<FilterChainDecorator> processor = ObservationObjectPostProcessor.requests(this.registry,
            this.settings, ObservationFilterChainDecorator::new);
    FilterChainDecorator original = (chain, filters) -> chain;
    assertThat(processor.postProcess(original)).isInstanceOf(ObservationFilterChainDecorator.class);

    this.beans.registerSingleton("defaults", SecurityObservationSettings.withDefaults().build());
    assertThat(processor.postProcess(original)).isSameAs(original);

    this.beans.registerSingleton("other", SecurityObservationSettings.noObservations());
    assertThat(processor.postProcess(original)).isInstanceOf(ObservationFilterChainDecorator.class);
  }

  @Test
  void reactiveAuthenticationWhenOnlyAuthenticationsDisabledThenReturnsOriginalManager() {
    this.beans.registerSingleton("registry", mock(ObservationRegistry.class));
    this.beans.registerSingleton("settings", SecurityObservationSettings.withDefaults()
            .shouldObserveRequests(true).shouldObserveAuthentications(false).build());
    var processor = ObservationObjectPostProcessor.reactiveAuthentication(this.registry, this.settings);
    ReactiveAuthenticationManager manager = mock(ReactiveAuthenticationManager.class);
    assertThat(processor.postProcess(manager)).isSameAs(manager);
  }

}
