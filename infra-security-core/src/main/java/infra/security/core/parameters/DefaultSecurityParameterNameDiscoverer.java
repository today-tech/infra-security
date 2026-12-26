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

package infra.security.core.parameters;

import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

import infra.core.CompositeParameterNameDiscoverer;
import infra.core.DefaultParameterNameDiscoverer;
import infra.core.ParameterNameDiscoverer;
import infra.util.Assert;
import infra.util.ClassUtils;

/**
 * INFRA Security's default {@link ParameterNameDiscoverer} which tries a number of
 * {@link ParameterNameDiscoverer} depending on what is found on the classpath.
 *
 * <ul>
 * <li>Will use an instance of {@link AnnotationParameterNameDiscoverer} with {@link P} as
 * a valid annotation. If, Infra Data is on the classpath will also add Param annotation.
 * </li>
 * </ul>
 *
 * @author Rob Winch
 * @see AnnotationParameterNameDiscoverer
 */
public class DefaultSecurityParameterNameDiscoverer extends CompositeParameterNameDiscoverer {

  private static final String DATA_PARAM_CLASSNAME = "infra.data.repository.query.Param";

  private static final boolean DATA_PARAM_PRESENT = ClassUtils.isPresent(DATA_PARAM_CLASSNAME,
          DefaultSecurityParameterNameDiscoverer.class.getClassLoader());

  /**
   * Creates a new instance with only the default {@link ParameterNameDiscoverer}
   * instances.
   */
  public DefaultSecurityParameterNameDiscoverer() {
    this(Collections.emptyList());
  }

  /**
   * Creates a new instance that first tries the passed in
   * {@link ParameterNameDiscoverer} instances.
   *
   * @param parameterNameDiscovers the {@link ParameterNameDiscoverer} before trying the
   * defaults. Cannot be null.
   */
  public DefaultSecurityParameterNameDiscoverer(List<? extends ParameterNameDiscoverer> parameterNameDiscovers) {
    Assert.notNull(parameterNameDiscovers, "parameterNameDiscovers is required");
    for (ParameterNameDiscoverer discover : parameterNameDiscovers) {
      addDiscoverer(discover);
    }
    Set<String> annotationClassesToUse = new HashSet<>(2);
    annotationClassesToUse.add(P.class.getName());
    if (DATA_PARAM_PRESENT) {
      annotationClassesToUse.add(DATA_PARAM_CLASSNAME);
    }
    addDiscoverer(new AnnotationParameterNameDiscoverer(annotationClassesToUse),
            DefaultParameterNameDiscoverer.getSharedInstance());
  }

}
