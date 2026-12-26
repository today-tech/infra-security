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

import infra.context.annotation.AdviceMode;
import infra.context.annotation.Import;

import java.lang.annotation.Documented;
import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;

import infra.security.access.annotation.Secured;
import infra.security.access.prepost.PostAuthorize;
import infra.security.access.prepost.PostFilter;
import infra.security.access.prepost.PreAuthorize;
import infra.security.access.prepost.PreFilter;

/**
 * Enables INFRA Security Method Security.
 *
 * @author Evgeniy Cheban
 * @author Josh Cummings
 */
@Retention(RetentionPolicy.RUNTIME)
@Target(ElementType.TYPE)
@Documented
@Import(MethodSecuritySelector.class)
public @interface EnableMethodSecurity {

  /**
   * Determines if INFRA Security's {@link PreAuthorize}, {@link PostAuthorize},
   * {@link PreFilter}, and {@link PostFilter} annotations should be enabled. Default is
   * true.
   *
   * @return true if pre/post annotations should be enabled false otherwise
   */
  boolean prePostEnabled() default true;

  /**
   * Determines if INFRA Security's {@link Secured} annotation should be enabled.
   * Default is false.
   *
   * @return true if {@link Secured} annotation should be enabled false otherwise
   */
  boolean securedEnabled() default false;

  /**
   * Determines if JSR-250 annotations should be enabled. Default is false.
   *
   * @return true if JSR-250 should be enabled false otherwise
   */
  boolean jsr250Enabled() default false;

  /**
   * Indicate whether subclass-based (CGLIB) proxies are to be created as opposed to
   * standard Java interface-based proxies. The default is {@code false}. <strong>
   * Applicable only if {@link #mode()} is set to {@link AdviceMode#PROXY}</strong>.
   * <p>
   * Note that setting this attribute to {@code true} will affect <em>all</em>
   * Spring-managed beans requiring proxying, not just those marked with
   * {@code @Cacheable}. For example, other beans marked with Infra
   * {@code @Transactional} annotation will be upgraded to subclass proxying at the same
   * time. This approach has no negative impact in practice unless one is explicitly
   * expecting one type of proxy vs another, e.g. in tests.
   *
   * @return true if subclass-based (CGLIB) proxies are to be created
   */
  boolean proxyTargetClass() default false;

  /**
   * Indicate how security advice should be applied. The default is
   * {@link AdviceMode#PROXY}.
   *
   * @return the {@link AdviceMode} to use
   * @see AdviceMode
   */
  AdviceMode mode() default AdviceMode.PROXY;

  /**
   * Indicate additional offset in the ordering of the execution of the security
   * interceptors when multiple advices are applied at a specific joinpoint. I.e.,
   * precedence of each security interceptor enabled by this annotation will be
   * calculated as sum of its default precedence and offset. The default is 0.
   *
   * @return the offset in the order the security advisor should be applied
   */
  int offset() default 0;

}
