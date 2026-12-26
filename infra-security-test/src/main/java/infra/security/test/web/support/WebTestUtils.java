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

package infra.security.test.web.support;

import org.jspecify.annotations.Nullable;

import java.util.List;

import infra.beans.factory.NoSuchBeanDefinitionException;
import infra.context.ApplicationContext;
import infra.security.config.BeanIds;
import infra.security.config.annotation.web.configuration.WebSecurityConfiguration;
import infra.security.web.context.HttpSessionSecurityContextRepository;
import infra.security.web.context.SecurityContextHolderFilter;
import infra.security.web.context.SecurityContextRepository;
import infra.security.web.csrf.CsrfFilter;
import infra.security.web.csrf.CsrfTokenRepository;
import infra.security.web.csrf.CsrfTokenRequestHandler;
import infra.security.web.csrf.HttpSessionCsrfTokenRepository;
import infra.security.web.csrf.XorCsrfTokenRequestAttributeHandler;
import infra.test.util.ReflectionTestUtils;
import infra.util.Assert;
import infra.web.Filter;
import infra.web.ServerHttpExchange;

/**
 * A utility class for testing INFRA Security
 *
 * @author Rob Winch
 */
public abstract class WebTestUtils {

  private static final SecurityContextRepository DEFAULT_CONTEXT_REPO = new HttpSessionSecurityContextRepository();

  private static final CsrfTokenRepository DEFAULT_TOKEN_REPO = new HttpSessionCsrfTokenRepository();

  private static final CsrfTokenRequestHandler DEFAULT_CSRF_HANDLER = new XorCsrfTokenRequestAttributeHandler();

  private WebTestUtils() {
  }

  /**
   * Gets the {@link SecurityContextRepository} for the specified
   * {@link ServerHttpExchange}. If one is not found, a default
   * {@link HttpSessionSecurityContextRepository} is used.
   *
   * @param request the {@link ServerHttpExchange} to obtain the
   * {@link SecurityContextRepository}
   * @return the {@link SecurityContextRepository} for the specified
   * {@link ServerHttpExchange}
   */
  public static SecurityContextRepository getSecurityContextRepository(ServerHttpExchange request) {
    SecurityContextHolderFilter holderFilter = findFilter(request, SecurityContextHolderFilter.class);
    if (holderFilter != null) {
      SecurityContextRepository repository = ReflectionTestUtils.getField(holderFilter, "repository");
      Assert.state(repository != null, "SecurityContextRepository is required");
      return repository;
    }
    return DEFAULT_CONTEXT_REPO;
  }

  /**
   * Sets the {@link SecurityContextRepository} for the specified
   * {@link ServerHttpExchange}.
   *
   * @param request the {@link ServerHttpExchange} to obtain the
   * {@link SecurityContextRepository}
   * @param securityContextRepository the {@link SecurityContextRepository} to set
   */
  public static void setSecurityContextRepository(ServerHttpExchange request, SecurityContextRepository securityContextRepository) {
    SecurityContextHolderFilter holderFilter = findFilter(request, SecurityContextHolderFilter.class);
    if (holderFilter != null) {
      ReflectionTestUtils.setField(holderFilter, "repository", securityContextRepository);
    }
  }

  /**
   * Gets the {@link CsrfTokenRepository} for the specified {@link ServerHttpExchange}.
   * If one is not found, the default {@link HttpSessionCsrfTokenRepository} is used.
   *
   * @param request the {@link ServerHttpExchange} to obtain the
   * {@link CsrfTokenRepository}
   * @return the {@link CsrfTokenRepository} for the specified
   * {@link ServerHttpExchange}
   */
  public static @Nullable CsrfTokenRepository getCsrfTokenRepository(ServerHttpExchange request) {
    CsrfFilter filter = findFilter(request, CsrfFilter.class);
    if (filter == null) {
      return DEFAULT_TOKEN_REPO;
    }
    return ReflectionTestUtils.getField(filter, "tokenRepository");
  }

  /**
   * Gets the {@link CsrfTokenRequestHandler} for the specified
   * {@link ServerHttpExchange}. If one is not found, the default
   * {@link XorCsrfTokenRequestAttributeHandler} is used.
   *
   * @param request the {@link ServerHttpExchange} to obtain the
   * {@link CsrfTokenRequestHandler}
   * @return the {@link CsrfTokenRequestHandler} for the specified
   * {@link ServerHttpExchange}
   */
  public static @Nullable CsrfTokenRequestHandler getCsrfTokenRequestHandler(ServerHttpExchange request) {
    CsrfFilter filter = findFilter(request, CsrfFilter.class);
    if (filter == null) {
      return DEFAULT_CSRF_HANDLER;
    }
    return ReflectionTestUtils.getField(filter, "requestHandler");
  }

  /**
   * Sets the {@link CsrfTokenRepository} for the specified {@link ServerHttpExchange}.
   *
   * @param request the {@link ServerHttpExchange} to obtain the
   * {@link CsrfTokenRepository}
   * @param repository the {@link CsrfTokenRepository} to set
   */
  public static void setCsrfTokenRepository(ServerHttpExchange request, CsrfTokenRepository repository) {
    CsrfFilter filter = findFilter(request, CsrfFilter.class);
    if (filter != null) {
      ReflectionTestUtils.setField(filter, "tokenRepository", repository);
    }
  }

  @SuppressWarnings("unchecked")
  static <T extends Filter> @Nullable T findFilter(ServerHttpExchange request, Class<T> filterClass) {
    Filter infraSecurityFilterChain = getInfraSecurityFilterChain(request);
    if (infraSecurityFilterChain == null) {
      return null;
    }
    List<Filter> filters = ReflectionTestUtils.invokeMethod(infraSecurityFilterChain, "getFilters", request);
    if (filters == null) {
      return null;
    }
    for (Filter filter : filters) {
      if (filterClass.isAssignableFrom(filter.getClass())) {
        return (T) filter;
      }
    }
    return null;
  }

  private static @Nullable Filter getInfraSecurityFilterChain(ServerHttpExchange request) {
    Filter result = (Filter) request.getAttribute(BeanIds.INFRA_SECURITY_FILTER_CHAIN);
    if (result != null) {
      return result;
    }
    ApplicationContext applicationContext = request.getApplicationContext();
    if (applicationContext == null) {
      return null;
    }
    try {
      String beanName = WebSecurityConfiguration.DEFAULT_FILTER_NAME;
      return applicationContext.getBean(beanName, Filter.class);
    }
    catch (NoSuchBeanDefinitionException ex) {
      return null;
    }
  }

}
