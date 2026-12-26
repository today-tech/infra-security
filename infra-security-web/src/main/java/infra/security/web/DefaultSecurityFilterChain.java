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

package infra.security.web;

import org.jspecify.annotations.Nullable;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

import infra.beans.BeansException;
import infra.beans.factory.BeanFactory;
import infra.beans.factory.BeanFactoryAware;
import infra.beans.factory.BeanNameAware;
import infra.beans.factory.config.BeanDefinition;
import infra.beans.factory.config.ConfigurableBeanFactory;
import infra.logging.Logger;
import infra.logging.LoggerFactory;
import infra.security.web.util.matcher.RequestMatcher;
import infra.util.StringUtils;
import infra.web.Filter;
import infra.web.ServerHttpExchange;

/**
 * Standard implementation of {@code SecurityFilterChain}.
 *
 * @author Luke Taylor
 * @author Jinwoo Bae
 */
public final class DefaultSecurityFilterChain implements SecurityFilterChain, BeanNameAware, BeanFactoryAware {

  private static final Logger logger = LoggerFactory.getLogger(DefaultSecurityFilterChain.class);

  private final RequestMatcher requestMatcher;

  private final List<Filter> filters;

  private @Nullable String beanName;

  private @Nullable ConfigurableBeanFactory beanFactory;

  public DefaultSecurityFilterChain(RequestMatcher requestMatcher, Filter... filters) {
    this(requestMatcher, Arrays.asList(filters));
  }

  public DefaultSecurityFilterChain(RequestMatcher requestMatcher, List<Filter> filters) {
    if (filters.isEmpty()) {
      logger.debug("Will not secure {}", requestMatcher);
    }
    else {
      List<String> filterNames = new ArrayList<>(filters.size());
      for (Filter filter : filters) {
        filterNames.add(filter.getClass().getSimpleName());
      }
      String names = StringUtils.collectionToDelimitedString(filterNames, ", ");
      logger.debug("Will secure {} with filters: {}", requestMatcher, names);
    }
    this.requestMatcher = requestMatcher;
    this.filters = new ArrayList<>(filters);
  }

  public RequestMatcher getRequestMatcher() {
    return this.requestMatcher;
  }

  @Override
  public List<Filter> getFilters() {
    return this.filters;
  }

  @Override
  public boolean matches(ServerHttpExchange request) {
    return this.requestMatcher.matches(request);
  }

  @Override
  public String toString() {
    List<String> filterNames = new ArrayList<>();
    for (Filter filter : this.filters) {
      String name = filter.getClass().getSimpleName();
      if (name.endsWith("Filter")) {
        name = name.substring(0, name.length() - "Filter".length());
      }
      filterNames.add(name);
    }
    String declaration = this.getClass().getSimpleName();
    if (this.beanName != null) {
      declaration += " defined as '" + this.beanName + "'";
      if (this.beanFactory != null) {
        BeanDefinition bd = this.beanFactory.getBeanDefinition(this.beanName);
        String description = bd.getResourceDescription();
        if (description != null) {
          declaration += " in [" + description + "]";
        }
      }
    }
    return "%s matching [%s] and having filters %s".formatted(declaration, this.requestMatcher, filterNames);
  }

  @Override
  public void setBeanName(String name) {
    this.beanName = name;
  }

  @Override
  public void setBeanFactory(BeanFactory beanFactory) throws BeansException {
    if (beanFactory instanceof ConfigurableBeanFactory listable) {
      this.beanFactory = listable;
    }
  }

}
