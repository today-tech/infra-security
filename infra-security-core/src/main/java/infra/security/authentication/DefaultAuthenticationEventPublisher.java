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

package infra.security.authentication;

import org.jspecify.annotations.Nullable;

import java.lang.reflect.Constructor;
import java.lang.reflect.InvocationTargetException;
import java.util.HashMap;
import java.util.Map;

import infra.context.ApplicationEventPublisher;
import infra.context.ApplicationEventPublisherAware;
import infra.util.Assert;
import infra.logging.Logger;
import infra.logging.LoggerFactory;
import infra.security.authentication.event.AbstractAuthenticationEvent;
import infra.security.authentication.event.AbstractAuthenticationFailureEvent;
import infra.security.authentication.event.AuthenticationFailureBadCredentialsEvent;
import infra.security.authentication.event.AuthenticationFailureCredentialsExpiredEvent;
import infra.security.authentication.event.AuthenticationFailureDisabledEvent;
import infra.security.authentication.event.AuthenticationFailureExpiredEvent;
import infra.security.authentication.event.AuthenticationFailureLockedEvent;
import infra.security.authentication.event.AuthenticationFailureProviderNotFoundEvent;
import infra.security.authentication.event.AuthenticationFailureProxyUntrustedEvent;
import infra.security.authentication.event.AuthenticationFailureServiceExceptionEvent;
import infra.security.authentication.event.AuthenticationSuccessEvent;
import infra.security.core.Authentication;
import infra.security.core.AuthenticationException;
import infra.security.core.userdetails.UsernameNotFoundException;

/**
 * The default strategy for publishing authentication events.
 * <p>
 * Maps well-known <tt>AuthenticationException</tt> types to events and publishes them via
 * the application context. If configured as a bean, it will pick up the
 * <tt>ApplicationEventPublisher</tt> automatically. Otherwise, the constructor which
 * takes the publisher as an argument should be used.
 * <p>
 * The exception-mapping system can be fine-tuned by setting the
 * <tt>additionalExceptionMappings</tt> as a <code>java.util.Properties</code> object. In
 * the properties object, each of the keys represent the fully qualified classname of the
 * exception, and each of the values represent the name of an event class which subclasses
 * {@link AbstractAuthenticationFailureEvent}
 * and provides its constructor. The <tt>additionalExceptionMappings</tt> will be merged
 * with the default ones.
 *
 * @author Luke Taylor
 */
public class DefaultAuthenticationEventPublisher implements AuthenticationEventPublisher, ApplicationEventPublisherAware {

  private final Logger logger = LoggerFactory.getLogger(getClass());

  private @Nullable ApplicationEventPublisher applicationEventPublisher;

  private final HashMap<String, Constructor<? extends AbstractAuthenticationEvent>> exceptionMappings = new HashMap<>();

  private @Nullable Constructor<? extends AbstractAuthenticationFailureEvent> defaultAuthenticationFailureEventConstructor;

  public DefaultAuthenticationEventPublisher() {
    this(null);
  }

  public DefaultAuthenticationEventPublisher(@Nullable ApplicationEventPublisher applicationEventPublisher) {
    this.applicationEventPublisher = applicationEventPublisher;
    addMapping(BadCredentialsException.class.getName(), AuthenticationFailureBadCredentialsEvent.class);
    addMapping(UsernameNotFoundException.class.getName(), AuthenticationFailureBadCredentialsEvent.class);
    addMapping(AccountExpiredException.class.getName(), AuthenticationFailureExpiredEvent.class);
    addMapping(ProviderNotFoundException.class.getName(), AuthenticationFailureProviderNotFoundEvent.class);
    addMapping(DisabledException.class.getName(), AuthenticationFailureDisabledEvent.class);
    addMapping(LockedException.class.getName(), AuthenticationFailureLockedEvent.class);
    addMapping(AuthenticationServiceException.class.getName(), AuthenticationFailureServiceExceptionEvent.class);
    addMapping(CredentialsExpiredException.class.getName(), AuthenticationFailureCredentialsExpiredEvent.class);
    addMapping("infra.security.authentication.cas.ProxyUntrustedException", AuthenticationFailureProxyUntrustedEvent.class);
    addMapping("infra.security.oauth2.server.resource.InvalidBearerTokenException",
            AuthenticationFailureBadCredentialsEvent.class);
  }

  @Override
  public void publishAuthenticationSuccess(Authentication authentication) {
    if (this.applicationEventPublisher != null) {
      this.applicationEventPublisher.publishEvent(new AuthenticationSuccessEvent(authentication));
    }
  }

  @Override
  public void publishAuthenticationFailure(AuthenticationException exception, Authentication authentication) {
    Constructor<? extends AbstractAuthenticationEvent> constructor = getEventConstructor(exception);
    AbstractAuthenticationEvent event = null;
    if (constructor != null) {
      try {
        event = constructor.newInstance(authentication, exception);
      }
      catch (IllegalAccessException | InvocationTargetException | InstantiationException ignored) {
      }
    }
    if (event != null) {
      if (this.applicationEventPublisher != null) {
        this.applicationEventPublisher.publishEvent(event);
      }
    }
    else {
      if (this.logger.isDebugEnabled()) {
        this.logger.debug("No event was found for the exception {}", exception.getClass().getName());
      }
    }
  }

  private @Nullable Constructor<? extends AbstractAuthenticationEvent> getEventConstructor(
          AuthenticationException exception) {
    Constructor<? extends AbstractAuthenticationEvent> eventConstructor = this.exceptionMappings
            .get(exception.getClass().getName());
    return (eventConstructor != null) ? eventConstructor : this.defaultAuthenticationFailureEventConstructor;
  }

  @Override
  public void setApplicationEventPublisher(ApplicationEventPublisher applicationEventPublisher) {
    this.applicationEventPublisher = applicationEventPublisher;
  }

  /**
   * Sets additional exception to event mappings. These are automatically merged with
   * the default exception to event mappings that <code>ProviderManager</code> defines.
   *
   * @param mappings where keys are exception classes and values are event classes.
   */
  public void setAdditionalExceptionMappings(Map<Class<? extends AuthenticationException>, Class<? extends AbstractAuthenticationFailureEvent>> mappings) {
    Assert.notEmpty(mappings, "The mappings Map must not be empty nor null");
    for (var entry : mappings.entrySet()) {
      Class<?> exceptionClass = entry.getKey();
      Class<?> eventClass = entry.getValue();
      Assert.notNull(exceptionClass, "exceptionClass is required");
      Assert.notNull(eventClass, "eventClass is required");
      addMapping(exceptionClass.getName(), (Class<? extends AbstractAuthenticationFailureEvent>) eventClass);
    }
  }

  /**
   * Sets a default authentication failure event as a fallback event for any unmapped
   * exceptions not mapped in the exception mappings.
   *
   * @param defaultAuthenticationFailureEventClass is the authentication failure event
   * class to be fired for unmapped exceptions.
   */
  public void setDefaultAuthenticationFailureEvent(Class<? extends AbstractAuthenticationFailureEvent> defaultAuthenticationFailureEventClass) {
    Assert.notNull(defaultAuthenticationFailureEventClass,
            "defaultAuthenticationFailureEventClass is required");
    try {
      this.defaultAuthenticationFailureEventConstructor = defaultAuthenticationFailureEventClass
              .getConstructor(Authentication.class, AuthenticationException.class);
    }
    catch (NoSuchMethodException ex) {
      throw new RuntimeException("Default Authentication Failure event class %s has no suitable constructor"
              .formatted(defaultAuthenticationFailureEventClass.getName()));
    }
  }

  private void addMapping(String exceptionClass, Class<? extends AbstractAuthenticationFailureEvent> eventClass) {
    try {
      Constructor<? extends AbstractAuthenticationEvent> constructor = eventClass
              .getConstructor(Authentication.class, AuthenticationException.class);
      this.exceptionMappings.put(exceptionClass, constructor);
    }
    catch (NoSuchMethodException ex) {
      throw new RuntimeException(
              "Authentication event class %s has no suitable constructor".formatted(eventClass.getName()));
    }
  }

}
