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

import java.util.function.BiFunction;
import java.util.function.Function;
import java.util.function.Predicate;

import infra.beans.factory.ObjectProvider;
import infra.security.authentication.AuthenticationManager;
import infra.security.authentication.ObservationAuthenticationManager;
import infra.security.authentication.ObservationReactiveAuthenticationManager;
import infra.security.authentication.ReactiveAuthenticationManager;
import infra.security.authorization.AuthorizationManager;
import infra.security.authorization.ObservationAuthorizationManager;
import infra.security.authorization.ObservationReactiveAuthorizationManager;
import infra.security.authorization.ReactiveAuthorizationManager;
import infra.security.config.ObjectPostProcessor;
import io.micrometer.observation.ObservationRegistry;

/**
 * Decorates security objects when a unique, active {@link ObservationRegistry}
 * is available. If no unique {@link SecurityObservationSettings} bean is available,
 * all observations are enabled, including request observations.
 * <p>Use the declared interface type for the result of {@link #postProcess}, since
 * a decorator can have a different concrete type from the original object.
 *
 * @param <T> the type of object to observe
 * @author <a href="https://github.com/TAKETODAY">海子 Yang</a>
 * @since 1.0
 */
public final class ObservationObjectPostProcessor<T> implements ObjectPostProcessor<T> {

  private static final SecurityObservationSettings ALL = SecurityObservationSettings.withDefaults()
          .shouldObserveRequests(true)
          .shouldObserveAuthentications(true)
          .shouldObserveAuthorizations(true)
          .build();

  private final ObjectProvider<ObservationRegistry> registry;

  private final ObjectProvider<SecurityObservationSettings> settings;

  private final Predicate<SecurityObservationSettings> enabled;

  private final BiFunction<ObservationRegistry, T, T> decorator;

  private ObservationObjectPostProcessor(ObjectProvider<ObservationRegistry> registry,
          ObjectProvider<SecurityObservationSettings> settings, Predicate<SecurityObservationSettings> enabled,
          BiFunction<ObservationRegistry, T, T> decorator) {
    this.registry = registry;
    this.settings = settings;
    this.enabled = enabled;
    this.decorator = decorator;
  }

  /**
   * Observe authorization decisions made by an {@link AuthorizationManager}.
   */
  public static <T> ObjectPostProcessor<AuthorizationManager<T>> authorization(
          ObjectProvider<ObservationRegistry> registry, ObjectProvider<SecurityObservationSettings> settings) {
    return new ObservationObjectPostProcessor<>(registry, settings,
            SecurityObservationSettings::shouldObserveAuthorizations, ObservationAuthorizationManager::new);
  }

  /**
   * Observe authorization decisions made by a {@link ReactiveAuthorizationManager}.
   */
  public static <T> ObjectPostProcessor<ReactiveAuthorizationManager<T>> reactiveAuthorization(
          ObjectProvider<ObservationRegistry> registry, ObjectProvider<SecurityObservationSettings> settings) {
    return new ObservationObjectPostProcessor<>(registry, settings,
            SecurityObservationSettings::shouldObserveAuthorizations, ObservationReactiveAuthorizationManager::new);
  }

  /**
   * Observe authentication attempts made by an {@link AuthenticationManager}.
   */
  public static ObjectPostProcessor<AuthenticationManager> authentication(
          ObjectProvider<ObservationRegistry> registry, ObjectProvider<SecurityObservationSettings> settings) {
    return new ObservationObjectPostProcessor<>(registry, settings,
            SecurityObservationSettings::shouldObserveAuthentications, ObservationAuthenticationManager::new);
  }

  /**
   * Observe authentication attempts made by a {@link ReactiveAuthenticationManager}.
   */
  public static ObjectPostProcessor<ReactiveAuthenticationManager> reactiveAuthentication(
          ObjectProvider<ObservationRegistry> registry, ObjectProvider<SecurityObservationSettings> settings) {
    return new ObservationObjectPostProcessor<>(registry, settings,
            SecurityObservationSettings::shouldObserveAuthentications, ObservationReactiveAuthenticationManager::new);
  }

  /**
   * Replace the filter chain decorator with one created by the supplied factory
   * when request observations are enabled.
   */
  public static <T> ObjectPostProcessor<T> requests(ObjectProvider<ObservationRegistry> registry,
          ObjectProvider<SecurityObservationSettings> settings, Function<ObservationRegistry, T> factory) {
    return new ObservationObjectPostProcessor<>(registry, settings,
            SecurityObservationSettings::shouldObserveRequests, (r, object) -> factory.apply(r));
  }

  @Override
  @SuppressWarnings("unchecked")
  public <O extends T> O postProcess(O object) {
    ObservationRegistry registry = this.registry.getIfUnique(() -> ObservationRegistry.NOOP);
    if (registry.isNoop() || !this.enabled.test(this.settings.getIfUnique(() -> ALL))) {
      return object;
    }
    return (O) this.decorator.apply(registry, object);
  }

}
